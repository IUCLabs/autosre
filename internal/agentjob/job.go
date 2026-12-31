package agentjob

import (
	"fmt"
	"strconv"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

// Labels that link a Job to its run; the controller lists Jobs by LabelManagedBy and LabelComponent.
const (
	LabelManagedBy = "app.kubernetes.io/managed-by"
	LabelComponent = "app.kubernetes.io/component"
	LabelName      = "app.kubernetes.io/name"
	LabelRunID     = "autosre/run-id"
	LabelIncident  = "autosre/incident"
	managedBy      = "autosre"
	component      = "investigation"
	appName        = "autosre-agent"
)

// Selector matches every Job the controller made.
var Selector = LabelManagedBy + "=" + managedBy + "," + LabelComponent + "=" + component

// JobPrefix is prepended to a run id to name its Job.
const JobPrefix = "autosre-"

// Paths inside the pod; the init container installs ccproxy into ccproxyDir for the agent to run.
const (
	ccproxyDir = "/ccproxy"
	tmpDir     = "/tmp"
	// vaultTokenDir is where ccproxy's key client looks for a Vault-audience token before the default SA token.
	vaultTokenDir      = "/var/run/secrets/vault"
	vaultTokenAudience = "vault"
	// vaultTokenTTL is short since kubelet refreshes projected tokens before they expire, however long the Job runs.
	vaultTokenTTL = int64(3600)
	// nonRootID is distroless's nonroot user, so runAsNonRoot holds whatever USER the images name.
	nonRootID = 65532
	// kubeCADir holds the API server's CA from the kube-root-ca.crt ConfigMap every namespace has.
	kubeCADir       = "/var/run/secrets/kube-ca"
	kubeCAConfigMap = "kube-root-ca.crt"
	// TTLAfterFinished keeps a finished Job's pod logs readable for an hour.
	TTLAfterFinished = int32(3600)
)

// VaultTokenFile is the projected Vault-audience service account token the agent logs in to Vault with.
const VaultTokenFile = vaultTokenDir + "/token"

// KubeCAFile is the API server's CA bundle inside the agent container, mounted when kube access is configured.
const KubeCAFile = kubeCADir + "/ca.crt"

// LLMCommand is AUTOSRE_LLM_COMMAND for the agent, a JSON array as autosre's config reads it: ccproxy supplies the key.
const LLMCommand = `["/ccproxy/ccproxy","key","exec","--","claude","-p","--output-format","json"]`

// Spec is everything a Job needs beyond the run it is for.
type Spec struct {
	Namespace      string
	Image          string
	ServiceAccount string
	Timeout        time.Duration
	APIURL         string
	TokenSecret    string
	Resources      corev1.ResourceRequirements

	CCProxyImage    string
	CCProxyURL      string
	CCProxyRole     string
	VaultAddr       string
	VaultK8sMount   string
	VaultK8sRole    string
	CCProxyOIDCRole string

	LLMModel        string
	LLMTimeout      time.Duration
	LLMMaxTurns     int
	LLMMaxBudgetUSD float64
	LLMTools        string
	PersonaURL      string

	// KubeVaultPath, when set, has the agent mint a cluster token from Vault; the CA is mounted and the rest passed as env.
	KubeVaultPath string
	KubeNamespace string
	KubeServer    string
	// KubeClusterWide has the agent ask for a ClusterRoleBinding rather than a RoleBinding in KubeNamespace.
	KubeClusterWide bool
	// Context is operator-written site context for the prompt.
	Context string
}

// JobName is the Job a run id names; run ids are DNS labels short enough to take the prefix.
func JobName(runID string) string { return JobPrefix + runID }

var initResources = corev1.ResourceRequirements{
	Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("32Mi")},
	Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
}

func containerSecurity() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false),
		ReadOnlyRootFilesystem:   ptr.To(true),
		RunAsNonRoot:             ptr.To(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

// Job builds the investigation Job for one run of incident ref.
func (s Spec) Job(runID, ref string) *batchv1.Job {
	labels := map[string]string{
		LabelManagedBy: managedBy,
		LabelComponent: component,
		LabelName:      appName,
		LabelRunID:     runID,
		LabelIncident:  ref,
	}
	env := []corev1.EnvVar{
		{Name: "AUTOSRE_RUN_ID", Value: runID},
		{Name: "AUTOSRE_INCIDENT_REF", Value: ref},
		{Name: "AUTOSRE_API_URL", Value: s.APIURL},
		{Name: "AUTOSRE_TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: s.TokenSecret}, Key: "token"}}},
		{Name: "AUTOSRE_LLM_COMMAND", Value: LLMCommand},
		{Name: "AUTOSRE_LLM_TIMEOUT", Value: s.LLMTimeout.String()},
		{Name: "AUTOSRE_LLM_MAX_TURNS", Value: strconv.Itoa(s.LLMMaxTurns)},
		{Name: "AUTOSRE_LLM_MAX_BUDGET_USD", Value: strconv.FormatFloat(s.LLMMaxBudgetUSD, 'f', -1, 64)},
		{Name: "AUTOSRE_LLM_TOOLS", Value: s.LLMTools},
	}
	if s.LLMModel != "" {
		env = append(env, corev1.EnvVar{Name: "AUTOSRE_LLM_MODEL", Value: s.LLMModel})
	}
	if s.PersonaURL != "" {
		env = append(env, corev1.EnvVar{Name: "AUTOSRE_AGENT_PERSONA_URL", Value: s.PersonaURL})
	}
	if s.Context != "" {
		env = append(env, corev1.EnvVar{Name: "AUTOSRE_AGENT_CONTEXT", Value: s.Context})
	}
	mounts := []corev1.VolumeMount{
		{Name: "tmp", MountPath: tmpDir},
		{Name: "ccproxy", MountPath: ccproxyDir, ReadOnly: true},
		{Name: "vault-token", MountPath: vaultTokenDir, ReadOnly: true},
	}
	volumes := []corev1.Volume{
		{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: ptr.To(resource.MustParse("1Gi"))}}},
		{Name: "ccproxy", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: ptr.To(resource.MustParse("128Mi"))}}},
		{Name: "vault-token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience: vaultTokenAudience, ExpirationSeconds: ptr.To(vaultTokenTTL), Path: "token"}}},
		}}},
	}
	if s.KubeVaultPath != "" {
		env = append(env,
			corev1.EnvVar{Name: "AUTOSRE_AGENT_KUBE_VAULT_PATH", Value: s.KubeVaultPath},
			corev1.EnvVar{Name: "AUTOSRE_AGENT_KUBE_NAMESPACE", Value: s.KubeNamespace},
			corev1.EnvVar{Name: "AUTOSRE_AGENT_KUBE_SERVER", Value: s.KubeServer},
			corev1.EnvVar{Name: "AUTOSRE_AGENT_KUBE_CLUSTER_WIDE", Value: strconv.FormatBool(s.KubeClusterWide)},
		)
		mounts = append(mounts, corev1.VolumeMount{Name: "kube-ca", MountPath: kubeCADir, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{Name: "kube-ca", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: kubeCAConfigMap},
			Items:                []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}},
		}}})
	}
	env = append(env,
		corev1.EnvVar{Name: "VAULT_ADDR", Value: s.VaultAddr},
		corev1.EnvVar{Name: "VAULT_K8S_MOUNT", Value: s.VaultK8sMount},
		corev1.EnvVar{Name: "VAULT_K8S_ROLE", Value: s.VaultK8sRole},
		corev1.EnvVar{Name: "CCPROXY_OIDC_ROLE", Value: s.CCProxyOIDCRole},
		corev1.EnvVar{Name: "CCPROXY_URL", Value: s.CCProxyURL},
		corev1.EnvVar{Name: "CCPROXY_ROLE", Value: s.CCProxyRole},
		corev1.EnvVar{Name: "HOME", Value: tmpDir},
		corev1.EnvVar{Name: "DISABLE_UPDATES", Value: "1"},
		corev1.EnvVar{Name: "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", Value: "1"},
	)
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: JobName(runID), Namespace: s.Namespace, Labels: labels},
		Spec: batchv1.JobSpec{
			BackoffLimit:            ptr.To(int32(0)),
			ActiveDeadlineSeconds:   ptr.To(int64(s.Timeout / time.Second)),
			TTLSecondsAfterFinished: ptr.To(TTLAfterFinished),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					RestartPolicy:                corev1.RestartPolicyNever,
					ServiceAccountName:           s.ServiceAccount,
					AutomountServiceAccountToken: ptr.To(false),
					EnableServiceLinks:           ptr.To(false),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr.To(true),
						RunAsUser:      ptr.To(int64(nonRootID)),
						RunAsGroup:     ptr.To(int64(nonRootID)),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					InitContainers: []corev1.Container{{
						Name:            "ccproxy-install",
						Image:           s.CCProxyImage,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            []string{"key", "install", ccproxyDir},
						Resources:       initResources,
						SecurityContext: containerSecurity(),
						VolumeMounts:    []corev1.VolumeMount{{Name: "ccproxy", MountPath: ccproxyDir}},
					}},
					Containers: []corev1.Container{{
						Name:            "agent",
						Image:           s.Image,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            []string{"agent", "investigate"},
						Env:             env,
						Resources:       s.Resources,
						SecurityContext: containerSecurity(),
						VolumeMounts:    mounts,
					}},
					Volumes: volumes,
				},
			},
		},
	}
}

// Resources builds the agent container's requests and limits from config quantities.
func Resources(cpuRequest, memRequest, cpuLimit, memLimit string) (corev1.ResourceRequirements, error) {
	parse := func(name, v string) (resource.Quantity, error) {
		q, err := resource.ParseQuantity(v)
		if err != nil || q.Sign() <= 0 {
			return q, fmt.Errorf("%s must be a positive Kubernetes quantity, got %q", name, v)
		}
		return q, nil
	}
	var r corev1.ResourceRequirements
	cr, err := parse("agent_cpu_request", cpuRequest)
	if err != nil {
		return r, err
	}
	mr, err := parse("agent_memory_request", memRequest)
	if err != nil {
		return r, err
	}
	cl, err := parse("agent_cpu_limit", cpuLimit)
	if err != nil {
		return r, err
	}
	ml, err := parse("agent_memory_limit", memLimit)
	if err != nil {
		return r, err
	}
	if cr.Cmp(cl) > 0 || mr.Cmp(ml) > 0 {
		return r, fmt.Errorf("agent requests must not exceed agent limits")
	}
	r.Requests = corev1.ResourceList{corev1.ResourceCPU: cr, corev1.ResourceMemory: mr}
	r.Limits = corev1.ResourceList{corev1.ResourceCPU: cl, corev1.ResourceMemory: ml}
	return r, nil
}
