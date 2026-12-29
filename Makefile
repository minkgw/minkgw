MISE        := mise exec --
PYTHON      ?= python3
# Where the cluster runs. `k3d`: Docker Desktop + k3d (default). `colima`: a
# Colima vz VM running containerd + k3s (`colima start --vm-type vz --runtime
# containerd --kubernetes`); images are built with nerdctl straight into the
# cluster's containerd namespace, so there is no import step, and KUBECONFIG
# must point at the Colima context (`kubectl config view --minify --flatten
# --context colima`). Everything else (helm, conformance) is unchanged.
# `machine`: an apple/container machine built from deploy/machine/Dockerfile
# (systemd + k3s + nerdctl on k3s's containerd) running a custom guest kernel
# with the Kubernetes networking options (deploy/machine/README.md). Commands
# run inside the machine with the repo at the same path (home is shared).
PLATFORM    ?= k3d
MACHINE     ?= minkgw
ifeq ($(PLATFORM),colima)
DOCKER      := colima nerdctl -- --namespace k8s.io
IMPORT_IMAGE = @echo "$(1): built into the cluster's containerd, no import needed"
else ifeq ($(PLATFORM),machine)
DOCKER      := container machine run -n $(MACHINE) -w $(CURDIR) --user root docker
IMPORT_IMAGE = @echo "$(1): built into the cluster's containerd, no import needed"
else ifeq ($(PLATFORM),k3d)
DOCKER      := docker
IMPORT_IMAGE = $(MISE) k3d image import $(1) -c $(K3D_CLUSTER)
else
$(error unknown PLATFORM '$(PLATFORM)': use k3d, colima or machine)
endif
K3D_CLUSTER ?= minkgw-local
# k3s (Kubernetes) version for the local cluster. Gateway API v1.7 CRDs need
# Kubernetes >= 1.32 (CEL format helpers); track the latest stable k3s.
K3S_IMAGE   ?= rancher/k3s:v1.37.2-k3s1
HELM_RELEASE?= minkgw
HELM_CHART  := deploy/helm
NAMESPACE   ?= minkgw

CONTROLLER_REPO  := minkgw/controller
CONTROLLER_TAG   := dev
CONTROLLER_IMAGE := $(CONTROLLER_REPO):$(CONTROLLER_TAG)
DATAPLANE_REPO   := minkgw/dataplane
DATAPLANE_TAG    ?= dev
DATAPLANE_IMAGE  := $(DATAPLANE_REPO):$(DATAPLANE_TAG)

.PHONY: all k3d-up k3d-down build-controller build-dataplane build deploy deploy-cluster conformance-image conformance-run conformance-clean \
       ext-authz-e2e ha-dataplane-e2e crypto-agility-e2e perf-gate gateway-api-crds clean disk-check disk-report disk-prune

all: k3d-up build deploy

# ── Disk ───────────────────────────────────────────────────────────────────────
# Every build cycle leaves an image tag on the host, a second copy inside the
# k3d node (`k3d image import` never removes the previous one), BuildKit cache
# and a debug `target/`. A full disk has corrupted Docker's store and the k3s
# datastore four times, so image builds and imports refuse to start below
# DISK_MIN_FREE_GB and `disk-prune` is how the churn is reclaimed.
DISK_MIN_FREE_GB ?= 20
K3D_NODE := k3d-$(K3D_CLUSTER)-server-0

disk-check:
	@free=$$($(PYTHON) -c 'import os, shutil; print(shutil.disk_usage(os.environ["HOME"]).free >> 30)'); \
	if [ -z "$$free" ]; then echo "disk-check: cannot read free space for $$HOME"; exit 1; fi; \
	if [ "$$free" -lt $(DISK_MIN_FREE_GB) ]; then \
	  echo "disk-check: $$free GiB free on the host, need $(DISK_MIN_FREE_GB); run 'make disk-prune' (and 'make disk-report' to see what is using it)"; exit 1; fi

disk-report:
	@echo "host: $$(df -h "$$HOME" | awk 'NR==2 {print $$4 " free of " $$2}')"
	@raw="$$HOME/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"; [ ! -f "$$raw" ] || echo "Docker.raw: $$(du -h "$$raw" | cut -f1) on disk"
	@docker system df 2>/dev/null || true
	@docker exec $(K3D_NODE) sh -c 'echo "k3d node image store: $$(du -sh /var/lib/rancher/k3s/agent/containerd 2>/dev/null | cut -f1)"' 2>/dev/null || true
	@[ -d target ] && echo "cargo target/: $$(du -sh target | cut -f1)" || true

# Removes: tags of our images (controller, dataplane, conformance runner) that
# the cluster is not configured to run, on the host and inside the k3d node;
# dangling images; BuildKit records unused for three days (the cargo and go
# cache mounts are touched by every build and survive). The images to keep come
# from the chart: the controller Deployment's image and the dataplane image it
# provisions (`MINKGW_DATAPLANE_IMAGE`), plus the runner tag the Makefile
# targets use, so an idle cluster with no Gateway does not lose the dataplane
# image it will need for the next one.
OUR_IMAGES := ^minkgw/(controller|dataplane|conformance)
disk-prune:
	@keep="$$($(MISE) kubectl get deploy -n $(NAMESPACE) -o jsonpath='{.items[*].spec.template.spec.containers[*].image} {.items[*].spec.template.spec.containers[*].env[?(@.name=="MINKGW_DATAPLANE_IMAGE")].value}' 2>/dev/null) $(CONTROLLER_IMAGE) $(DATAPLANE_IMAGE) $(CONFORMANCE_IMAGE)"; \
	echo "keeping: $$keep"; \
	for img in $$($(DOCKER) images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | awk '$$0 ~ "$(OUR_IMAGES)"'); do \
	  case " $$keep " in *" $$img "*) ;; *) $(DOCKER) rmi "$$img" >/dev/null 2>&1 && echo "removed $$img";; esac; done
ifeq ($(PLATFORM),k3d)
	@keep="$$($(MISE) kubectl get deploy -n $(NAMESPACE) -o jsonpath='{.items[*].spec.template.spec.containers[*].image} {.items[*].spec.template.spec.containers[*].env[?(@.name=="MINKGW_DATAPLANE_IMAGE")].value}' 2>/dev/null) $(CONTROLLER_IMAGE) $(DATAPLANE_IMAGE) $(CONFORMANCE_IMAGE)"; \
	for img in $$(docker exec $(K3D_NODE) crictl images -o json 2>/dev/null | $(PYTHON) -c 'import sys,json; [print(t) for i in json.load(sys.stdin)["images"] for t in i["repoTags"]]' | sed 's#^docker.io/##' | awk '$$0 ~ "$(OUR_IMAGES)"'); do \
	  case " $$keep " in *" $$img "*) ;; *) docker exec $(K3D_NODE) crictl rmi "docker.io/$$img" >/dev/null 2>&1 && echo "removed $$img from $(K3D_NODE)";; esac; done
endif
	@$(DOCKER) image prune -f >/dev/null 2>&1 || true
ifeq ($(PLATFORM),machine)
	@# nerdctl has no `builder prune --filter`; buildctl trims the cache to the 20 GB cap buildkitd's GC enforces (deploy/machine/buildkitd.toml), newest records kept.
	@container machine run -n $(MACHINE) --user root -- buildctl prune --keep-storage 20000 >/dev/null 2>&1 || true
	@# Return the freed blocks to the host: the machine disk is a sparse file that only shrinks on trim.
	@container machine run -n $(MACHINE) --user root -- fstrim / >/dev/null 2>&1 || true
else
	@$(DOCKER) builder prune -f --filter until=72h >/dev/null 2>&1 || true
endif
	@$(MAKE) --no-print-directory disk-report

# ── Cluster ────────────────────────────────────────────────────────────────────

k3d-up:
	@$(MISE) k3d cluster list -o json | $(PYTHON) -c "import sys,json; clusters=[c['name'] for c in json.load(sys.stdin)]; sys.exit(0 if '$(K3D_CLUSTER)' in clusters else 1)" 2>/dev/null \
		&& echo "cluster $(K3D_CLUSTER) already exists" \
		|| $(MISE) k3d cluster create $(K3D_CLUSTER) \
			--image $(K3S_IMAGE) \
			--k3s-arg "--disable=traefik@server:0" \
			--k3s-arg "--disable=gateway-api-crd@server:0" \
			--wait

k3d-down:
	$(MISE) k3d cluster delete $(K3D_CLUSTER)

# ── Build ──────────────────────────────────────────────────────────────────────

build: build-controller build-dataplane

build-controller: disk-check
	$(DOCKER) build -t $(CONTROLLER_IMAGE) -f deploy/docker/Dockerfile.controller .

build-dataplane: disk-check
	$(DOCKER) build -t $(DATAPLANE_IMAGE) -f deploy/docker/Dockerfile.dataplane .

# ── Deploy ─────────────────────────────────────────────────────────────────────

GATEWAY_API_VERSION ?= v1.7.1
GATEWAY_API_CHANNEL ?= experimental
CHECK_GATEWAY_CRDS   = $(PYTHON) deploy/conformance/check-gateway-crds.py --expected-version $(GATEWAY_API_VERSION) --expected-channel $(GATEWAY_API_CHANNEL)
# Installs the pinned Gateway API CRD bundle (supported `(version, channel)`
# pairs are enforced by deploy/conformance/check-gateway-crds.py). Skipped only
# when every expected and installed Gateway API CRD already matches: re-applying
# can fail on older API servers (the v1.7 bundle uses CEL helpers such as
# format.dns1123Subdomain() and format.qualifiedName() that need Kubernetes 1.32).
gateway-api-crds:
	@set -eu; \
	$(CHECK_GATEWAY_CRDS) --validate-bundle; \
	helm_crd=$$($(MISE) kubectl get crd helmcharts.helm.cattle.io --ignore-not-found -o name); \
	if [ -n "$$helm_crd" ]; then \
		chart=$$($(MISE) kubectl -n kube-system get helmchart.helm.cattle.io/gateway-api-crd --ignore-not-found -o name); \
		if [ -n "$$chart" ]; then \
			echo "ERROR: k3s bundled HelmChart kube-system/gateway-api-crd is active and will overwrite Gateway API CRDs (forceConflicts/takeOwnership)." >&2; \
			echo "Restart k3s with --disable=gateway-api-crd (k3d: 'make k3d-down k3d-up')." >&2; \
			exit 1; \
		fi; \
	fi; \
	crds_json=$$($(MISE) kubectl get crd -o json); \
	rc=0; printf '%s' "$$crds_json" | $(CHECK_GATEWAY_CRDS) || rc=$$?; \
	case $$rc in \
		0) echo "Gateway API CRDs $(GATEWAY_API_VERSION) ($(GATEWAY_API_CHANNEL)) already installed" ;; \
		1) echo "==> installing Gateway API CRDs $(GATEWAY_API_VERSION) ($(GATEWAY_API_CHANNEL))"; \
		   $(MISE) kubectl apply --server-side --force-conflicts -f https://github.com/kubernetes-sigs/gateway-api/releases/download/$(GATEWAY_API_VERSION)/$(GATEWAY_API_CHANNEL)-install.yaml; \
		   crds_json=$$($(MISE) kubectl get crd -o json); \
		   rc=0; printf '%s' "$$crds_json" | $(CHECK_GATEWAY_CRDS) || rc=$$?; \
		   case $$rc in \
		       0) ;; \
		       1) echo "ERROR: Gateway API CRDs still inconsistent after apply; delete the stale CRDs listed above or recreate the cluster." >&2; exit 1 ;; \
		       *) exit $$rc ;; \
		   esac ;; \
		*) exit $$rc ;; \
	esac

# Dev deploy: one dataplane Deployment + Service per Gateway. Gateway addresses
# are ClusterIPs, so the conformance suite runs in-cluster (`make conformance-run`).
# On k3d the whole deploy, CRDs included, is pinned to $(K3D_CLUSTER) whatever
# the current kube context is. colima and machine use the caller's KUBECONFIG.
ifeq ($(PLATFORM),k3d)
deploy:
	@set -eu; \
	kubeconfig=$$($(MISE) k3d kubeconfig write $(K3D_CLUSTER)); \
	test -s "$$kubeconfig" || { echo "deploy: no kubeconfig for k3d cluster $(K3D_CLUSTER)"; exit 1; }; \
	$(MAKE) --no-print-directory deploy-cluster KUBECONFIG="$$kubeconfig"
else
deploy: deploy-cluster
endif

deploy-cluster: gateway-api-crds disk-check
	$(call IMPORT_IMAGE,$(CONTROLLER_IMAGE))
	$(call IMPORT_IMAGE,$(DATAPLANE_IMAGE))
	$(MISE) helm upgrade --install $(HELM_RELEASE) $(HELM_CHART) \
		--namespace $(NAMESPACE) \
		--create-namespace \
		--set controller.image.repository=$(CONTROLLER_REPO) \
		--set controller.image.tag=$(CONTROLLER_TAG) \
		--set controller.image.pullPolicy=Never \
		--set dataplane.image.repository=$(DATAPLANE_REPO) \
		--set dataplane.image.tag=$(DATAPLANE_TAG) \
		--set dataplane.image.pullPolicy=Never \
		--set dataplane.service.type=ClusterIP \
		--set dataplane.replicasPerGateway=1 \
		--wait

# ── Clean ──────────────────────────────────────────────────────────────────────

clean: k3d-down

# ── Conformance (in-cluster) ─────────────────────────────────────────────────
# The Gateway API suite runs from inside the cluster: Gateway addresses are the
# per-Gateway Services' ClusterIPs, which only pods can reach. Usage:
#   make conformance-image           # build + import the runner image
#   make conformance-run             # all profiles (HTTP, GRPC, TLS, TCP, UDP); report -> tests/conformance/conformance-report.yaml
#   make conformance-run CONFORMANCE_RUN='TestConformance/HTTPRouteMultipleGateways$$'
CONFORMANCE_TAG   ?= dev
CONFORMANCE_IMAGE := minkgw/conformance:$(CONFORMANCE_TAG)
CONFORMANCE_RUN   ?= TestConformance
CONFORMANCE_TIMEOUT ?= 40m
# The report's implementation.version: the release tag the chart is cut from.
CONFORMANCE_IMPL_VERSION ?= v$(shell awk '/^version:/ {print $$2}' deploy/helm/Chart.yaml)

conformance-image: disk-check
	$(DOCKER) build -t $(CONFORMANCE_IMAGE) -f deploy/conformance/Dockerfile.runner .
	$(call IMPORT_IMAGE,$(CONFORMANCE_IMAGE))

conformance-run:
	-$(MISE) kubectl delete job conformance -n minkgw-conformance --ignore-not-found --wait=true >/dev/null 2>&1
	@# A previous run's cleanup may still be terminating the suite namespaces; a new run cannot create into them.
	@for ns in gateway-conformance-infra gateway-conformance-app-backend gateway-conformance-web-backend gateway-conformance-mesh; do \
		$(MISE) kubectl wait --for=delete ns/$$ns --timeout=180s >/dev/null 2>&1 || true; done
	CONFORMANCE_IMAGE=$(CONFORMANCE_IMAGE) CONFORMANCE_RUN='$(CONFORMANCE_RUN)' CONFORMANCE_TIMEOUT=$(CONFORMANCE_TIMEOUT) CONFORMANCE_IMPL_VERSION=$(CONFORMANCE_IMPL_VERSION) \
		$(PYTHON) deploy/conformance/render-job.py | $(MISE) kubectl apply -f -
	@echo "==> waiting for the conformance pod"
	@for i in $$(seq 1 60); do \
		phase=$$($(MISE) kubectl get pod -l app.kubernetes.io/name=minkgw-conformance -n minkgw-conformance -o jsonpath='{.items[0].status.phase}' 2>/dev/null); \
		case "$$phase" in Running|Succeeded|Failed) break;; esac; sleep 3; done
	$(MISE) kubectl logs -f job/conformance -n minkgw-conformance | tee /tmp/conformance-incluster.txt
	@$(PYTHON) deploy/conformance/extract-report.py $(if $(filter TestConformance,$(CONFORMANCE_RUN)),--require-full) /tmp/conformance-incluster.txt tests/conformance/conformance-report.yaml

conformance-clean:
	-$(MISE) kubectl delete -f deploy/conformance/job.yaml --ignore-not-found

ext-authz-e2e:
	$(PYTHON) -W error tests/e2e/ext_authz_smoke.py --verbose --cleanup

ha-dataplane-e2e:
	$(PYTHON) -W error tests/e2e/ha_dataplane_smoke.py --verbose --cleanup

# Live k3s MIP-0002 crypto-agility e2e suite. Stage 3 recycles minkgw-controller
# pods in namespace `minkgw` to sever an existing gRPC stream across conntrack,
# so running against a dedicated/disposable cluster requires opting in via:
#   make crypto-agility-e2e CRYPTO_AGILITY_E2E_ARGS=--allow-controller-restart
CRYPTO_AGILITY_E2E_ARGS ?=
crypto-agility-e2e:
	$(PYTHON) -W error tests/e2e/crypto_agility_e2e.py --verbose --cleanup $(CRYPTO_AGILITY_E2E_ARGS)

# Instruction counts of the hot paths compared with the merge base with
# origin/main, as in CI, or with an older commit PERF_BASE, for which accepted
# regressions do not count. Needs valgrind, so Linux only.
perf-gate:
	$(PYTHON) scripts/ci/perf-gate.py $(if $(PERF_BASE),--since $(PERF_BASE))
