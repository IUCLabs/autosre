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
	if p.ServiceAccountName != "autosre-agent" || *p.AutomountServiceAccountToken || p.RestartPolicy != corev1.RestartPolicyNever || *p.EnableServiceLinks {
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
	vols := map[string]corev1.Volume{}
	for _, v := range p.Volumes {
		vols[v.Name] = v
	}
	if vols["tmp"].EmptyDir == nil || vols["ccproxy"].EmptyDir == nil || len(vols) != 3 {
		t.Fatalf("volumes %+v", p.Volumes)
	}
	vt := vols["vault-token"].Projected
	if vt == nil || len(vt.Sources) != 1 || vt.Sources[0].ServiceAccountToken == nil {
		t.Fatalf("vault-token volume %+v", vols["vault-token"])
	}
	if sat := vt.Sources[0].ServiceAccountToken; sat.Audience != "vault" || sat.Path != "token" || sat.ExpirationSeconds == nil || *sat.ExpirationSeconds < 600 {
		t.Fatalf("vault token projection %+v", sat)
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
	if mounts["/tmp"].Name != "tmp" || mounts["/ccproxy"].Name != "ccproxy" || !mounts["/ccproxy"].ReadOnly ||
		mounts["/var/run/secrets/vault"].Name != "vault-token" || !mounts["/var/run/secrets/vault"].ReadOnly || len(mounts) != 3 {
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
		"AUTOSRE_LLM_TOOLS":          "default",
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
	if _, ok := env["AUTOSRE_AGENT_PERSONA_URL"]; ok {
		t.Fatal("no persona url must set no persona env")
	}
	s = testSpec()
	s.PersonaURL = "https://example.com/personas/sre.md"
	if v := envMap(t, s.Job("run-1", "inc-00000000000000aa").Spec.Template.Spec.Containers[0])["AUTOSRE_AGENT_PERSONA_URL"].Value; v != s.PersonaURL {
		t.Fatalf("persona env %q", v)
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

func TestJobPassesToolsOff(t *testing.T) {
	s := testSpec()
	s.LLMTools = ""
	j := s.Job("run-0123456789abcdef", "inc-00000000000000aa")
	env := envMap(t, j.Spec.Template.Spec.Containers[0])
	if e, ok := env["AUTOSRE_LLM_TOOLS"]; !ok || e.Value != "" {
		t.Fatalf("tools off must reach the agent as an empty AUTOSRE_LLM_TOOLS, got %+v %t", e, ok)
	}
}

func TestJobPassesNoCaps(t *testing.T) {
	s := testSpec()
	s.LLMMaxTurns, s.LLMMaxBudgetUSD = 0, 0
	env := envMap(t, s.Job("run-0123456789abcdef", "inc-00000000000000aa").Spec.Template.Spec.Containers[0])
	for _, k := range []string{"AUTOSRE_LLM_MAX_TURNS", "AUTOSRE_LLM_MAX_BUDGET_USD"} {
		if e, ok := env[k]; !ok || e.Value != "0" {
			t.Errorf("no cap must reach the agent as %s=0, got %+v %t", k, e, ok)
		}
	}
}

func TestJobKubeAccessAndContext(t *testing.T) {
	p := testSpec().Job("run-1", "inc-00000000000000aa").Spec.Template.Spec
	env := envMap(t, p.Containers[0])
	for _, k := range []string{"AUTOSRE_AGENT_KUBE_VAULT_PATH", "AUTOSRE_AGENT_KUBE_NAMESPACE", "AUTOSRE_AGENT_KUBE_SERVER", "AUTOSRE_AGENT_KUBE_CLUSTER_WIDE", "AUTOSRE_AGENT_CONTEXT"} {
		if _, ok := env[k]; ok {
			t.Errorf("%s set while kube access and context are off", k)
		}
	}
	for _, v := range p.Volumes {
		if v.Name == "kube-ca" {
			t.Fatal("kube-ca mounted while kube access is off")
		}
	}

	s := testSpec()
	s.KubeVaultPath, s.KubeNamespace, s.KubeServer, s.Context = "kubernetes/creds/readonly", "autosre", "https://kubernetes.default.svc", "Site: lab.\nUse kubectl."
	s.KubeClusterWide = true
	p = s.Job("run-1", "inc-00000000000000aa").Spec.Template.Spec
	env = envMap(t, p.Containers[0])
	for k, v := range map[string]string{
		"AUTOSRE_AGENT_KUBE_VAULT_PATH":   "kubernetes/creds/readonly",
		"AUTOSRE_AGENT_KUBE_NAMESPACE":    "autosre",
		"AUTOSRE_AGENT_KUBE_SERVER":       "https://kubernetes.default.svc",
		"AUTOSRE_AGENT_KUBE_CLUSTER_WIDE": "true",
		"AUTOSRE_AGENT_CONTEXT":           "Site: lab.\nUse kubectl.",
	} {
		if env[k].Value != v {
			t.Errorf("env %s = %q, want %q", k, env[k].Value, v)
		}
	}
	var ca *corev1.Volume
	for i := range p.Volumes {
		if p.Volumes[i].Name == "kube-ca" {
			ca = &p.Volumes[i]
		}
	}
	if ca == nil || ca.ConfigMap == nil || ca.ConfigMap.Name != "kube-root-ca.crt" || len(ca.ConfigMap.Items) != 1 || ca.ConfigMap.Items[0].Key != "ca.crt" {
		t.Fatalf("kube-ca volume %+v", ca)
	}
	found := false
	for _, m := range p.Containers[0].VolumeMounts {
		if m.Name == "kube-ca" {
			found = m.ReadOnly && m.MountPath+"/"+ca.ConfigMap.Items[0].Path == KubeCAFile
		}
	}
	if !found {
		t.Fatalf("kube-ca mount %+v", p.Containers[0].VolumeMounts)
	}
}
