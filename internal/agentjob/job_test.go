package agentjob

import (
	"encoding/json"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/IUCLabs/autosre/internal/llm"
)

func envMap(t *testing.T, c corev1.Container) map[string]corev1.EnvVar {
	t.Helper()
	m := map[string]corev1.EnvVar{}
	for _, e := range c.Env {
		if _, dup := m[e.Name]; dup {
			t.Fatalf("env %s set twice", e.Name)
		}
		m[e.Name] = e
	}
	return m
}

func TestJobSpec(t *testing.T) {
	j := testSpec().Job("run-0123456789abcdef", "inc-00000000000000aa")
	if j.Name != "autosre-run-0123456789abcdef" || j.Namespace != ns {
		t.Fatalf("name %s/%s", j.Namespace, j.Name)
	}
	for k, v := range map[string]string{LabelRunID: "run-0123456789abcdef", LabelIncident: "inc-00000000000000aa", LabelManagedBy: "autosre", LabelComponent: "investigation"} {
		if j.Labels[k] != v || j.Spec.Template.Labels[k] != v {
			t.Errorf("label %s = %q / %q", k, j.Labels[k], j.Spec.Template.Labels[k])
		}
	}
	if *j.Spec.BackoffLimit != 0 || *j.Spec.ActiveDeadlineSeconds != 900 || *j.Spec.TTLSecondsAfterFinished != 3600 {
		t.Fatalf("job spec %+v", j.Spec)
	}
	p := j.Spec.Template.Spec
	if p.ServiceAccountName != "autosre-agent" || !*p.AutomountServiceAccountToken || p.RestartPolicy != corev1.RestartPolicyNever || *p.EnableServiceLinks {
		t.Fatalf("pod spec %+v", p)
	}
	if !*p.SecurityContext.RunAsNonRoot || *p.SecurityContext.RunAsUser == 0 || p.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("pod security %+v", p.SecurityContext)
	}
	for _, c := range append(slices.Clone(p.InitContainers), p.Containers...) {
		sc := c.SecurityContext
		if !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation || !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) ||
			sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || !*sc.RunAsNonRoot {
			t.Errorf("%s security %+v", c.Name, sc)
		}
		if c.Resources.Limits.Cpu().IsZero() || c.Resources.Limits.Memory().IsZero() || c.Resources.Requests.Memory().IsZero() {
			t.Errorf("%s has no resources", c.Name)
		}
	}
	vols := map[string]bool{}
	for _, v := range p.Volumes {
		vols[v.Name] = v.EmptyDir != nil
	}
	if !vols["tmp"] || !vols["ccproxy"] || len(vols) != 2 {
		t.Fatalf("volumes %+v", p.Volumes)
	}

	init := p.InitContainers[0]
	if init.Image != "ghcr.io/iuclabs/ccproxy:v0.1.0" || !slices.Equal(init.Args, []string{"key", "install", "/ccproxy"}) ||
		len(init.VolumeMounts) != 1 || init.VolumeMounts[0].MountPath != "/ccproxy" || init.VolumeMounts[0].ReadOnly {
		t.Fatalf("init %+v", init)
	}
	main := p.Containers[0]
	if main.Image != "example.org/autosre:v1" || !slices.Equal(main.Args, []string{"agent", "investigate"}) {
		t.Fatalf("main %+v", main)
	}
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range main.VolumeMounts {
		mounts[m.MountPath] = m
	}
	if mounts["/tmp"].Name != "tmp" || mounts["/ccproxy"].Name != "ccproxy" || !mounts["/ccproxy"].ReadOnly {
		t.Fatalf("main mounts %+v", main.VolumeMounts)
	}
	if !main.Resources.Requests.Cpu().Equal(resource.MustParse("250m")) || !main.Resources.Limits.Memory().Equal(resource.MustParse("1Gi")) {
		t.Fatalf("main resources %+v", main.Resources)
	}
	env := envMap(t, main)
	for k, v := range map[string]string{
		"AUTOSRE_RUN_ID":             "run-0123456789abcdef",
		"AUTOSRE_INCIDENT_REF":       "inc-00000000000000aa",
		"AUTOSRE_API_URL":            "http://autosre:8080",
		"AUTOSRE_LLM_MODEL":          "sonnet",
		"AUTOSRE_LLM_TIMEOUT":        "5m0s",
		"AUTOSRE_LLM_MAX_TURNS":      "10",
		"AUTOSRE_LLM_MAX_BUDGET_USD": "1.5",
		"VAULT_ADDR":                 "https://vault.example.org",
		"VAULT_K8S_MOUNT":            "kubernetes",
		"VAULT_K8S_ROLE":             "autosre-agent",
		"CCPROXY_OIDC_ROLE":          "ccproxy",
		"CCPROXY_URL":                "https://ccproxy.example.org",
		"CCPROXY_ROLE":               "autosre",
		"HOME":                       "/tmp",
		"DISABLE_UPDATES":            "1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
	} {
		if env[k].Value != v {
			t.Errorf("env %s = %q, want %q", k, env[k].Value, v)
		}
	}
	tok := env["AUTOSRE_TOKEN"]
	if tok.Value != "" || tok.ValueFrom == nil || tok.ValueFrom.SecretKeyRef.Name != "autosre-agent-token" || tok.ValueFrom.SecretKeyRef.Key != "token" {
		t.Fatalf("token env %+v", tok)
	}
	var argv []string
	if err := json.Unmarshal([]byte(env["AUTOSRE_LLM_COMMAND"].Value), &argv); err != nil {
		t.Fatalf("llm command is not a JSON array: %v", err)
	}
	if !slices.Equal(argv, []string{"/ccproxy/ccproxy", "key", "exec", "--", "claude", "-p", "--output-format", "json"}) {
		t.Fatalf("llm command %v", argv)
	}
	if err := llm.ValidateCommand(argv); err != nil {
		t.Fatalf("llm command rejected by the runner: %v", err)
	}

	s := testSpec()
	s.LLMModel = ""
	if _, ok := envMap(t, s.Job("run-1", "inc-00000000000000aa").Spec.Template.Spec.Containers[0])["AUTOSRE_LLM_MODEL"]; ok {
		t.Fatal("an empty model must leave Claude Code's default")
	}
}

func TestJobSpecCA(t *testing.T) {
	plain := testSpec().Job("run-1", "inc-00000000000000aa").Spec.Template.Spec
	for _, v := range plain.Volumes {
		if v.Name == "ca" {
			t.Fatal("ca volume without agent_ca_configmap")
		}
	}
	for _, k := range []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_DIR"} {
		if _, ok := envMap(t, plain.Containers[0])[k]; ok {
			t.Errorf("%s set without agent_ca_configmap", k)
		}
	}

	s := testSpec()
	s.CAConfigMap, s.CAKey = "internal-ca", "bundle.pem"
	p := s.Job("run-1", "inc-00000000000000aa").Spec.Template.Spec
	var ca *corev1.Volume
	for i := range p.Volumes {
		if p.Volumes[i].Name == "ca" {
			ca = &p.Volumes[i]
		}
	}
	if ca == nil || ca.ConfigMap == nil || ca.ConfigMap.Name != "internal-ca" || *ca.ConfigMap.DefaultMode != 0o444 ||
		len(ca.ConfigMap.Items) != 1 || ca.ConfigMap.Items[0] != (corev1.KeyToPath{Key: "bundle.pem", Path: "ca.crt"}) {
		t.Fatalf("ca volume %+v", ca)
	}
	main := p.Containers[0]
	var mount *corev1.VolumeMount
	for i := range main.VolumeMounts {
		if main.VolumeMounts[i].Name == "ca" {
			mount = &main.VolumeMounts[i]
		}
	}
	if mount == nil || mount.MountPath != "/etc/autosre/ca" || !mount.ReadOnly || mount.SubPath != "" {
		t.Fatalf("ca mount %+v", mount)
	}
	env := envMap(t, main)
	if env["NODE_EXTRA_CA_CERTS"].Value != "/etc/autosre/ca/ca.crt" || env["SSL_CERT_DIR"].Value != "/etc/ssl/certs:/etc/pki/tls/certs:/etc/autosre/ca" {
		t.Fatalf("ca env %+v %+v", env["NODE_EXTRA_CA_CERTS"], env["SSL_CERT_DIR"])
	}
	init := p.InitContainers[0]
	if len(init.VolumeMounts) != 1 || len(init.Env) != 0 {
		t.Fatalf("init container must not see the CA: %+v", init)
	}
}

func TestResources(t *testing.T) {
	if _, err := Resources("250m", "512Mi", "1", "1Gi"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][4]string{
		{"x", "512Mi", "1", "1Gi"},
		{"250m", "0", "1", "1Gi"},
		{"2", "512Mi", "1", "1Gi"},
		{"250m", "2Gi", "1", "1Gi"},
		{"-1", "512Mi", "1", "1Gi"},
	} {
		if _, err := Resources(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}
