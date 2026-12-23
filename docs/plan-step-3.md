# Implementation plan, step 3: Kubernetes

Status: 2026-12-21

## Result

Besides its servers, a workspace also shows its clusters: state, CVEs in the running images and who manages an application. Updates take the way that fits: as a merge request when ArgoCD or Flux is in charge, otherwise with `helm upgrade` or through the API. The app updates the operating system of the nodes one after the other with cordon and drain. Plan, preflight, approval, follow-up and protocol are the same as in step 2.

Not in step 3: upgrades of Kubernetes itself (display only), building clusters, Prometheus and alerts, managing ArgoCD or Flux, building images, managing permissions and secrets.

## Existing parts

| Part | Use |
|---|---|
| Yggdrasil: `collectors/k8s_api.py`, `snapshot/models.py` | Model for the query and the data model. To be added are image digests, owners (ArgoCD, Flux, Helm), volumes and certificates |
| Yggdrasil: `assessment/rules.py` | Rules on nodes, failing pods and restarts |
| Yggdrasil: ClusterRole in the Helm chart | Basis for read access without access to secrets |
| Hlidskjalf: SBOMs and matching of images | applies unchanged once the digest is known |
| Hlidskjalf: plan, approval, run, follow-up | is extended for clusters, the rules stay the same |

## Checked beforehand

Trial on 2026-12-21 with k3s v1.37.4 on VMs with Ubuntu 24.04: one cluster with three nodes including ArgoCD 3.6.7 and one with one node including Flux.

| Question | Result |
|---|---|
| Is read access without secrets enough for health? | For nodes, pods, applications, ArgoCD and Flux, yes. The fill level of volumes needs the permission `nodes/proxy`, which also gives access to the kubelet. Certificates are in secrets. |
| Is there a fixed digest for every running image? | Yes, once the container has started. The digest belongs to the list of all architectures and can be fetched from the registry. Which architecture runs is stated at the node and must be passed to Trivy. Only containers whose image could not be pulled are left without a digest. |
| Can owners be recognised reliably? | Yes, if the order is right: ArgoCD, then Flux, then Helm. ArgoCD writes `argocd.argoproj.io/tracking-id` to every object, also to nested applications. A chart under ArgoCD does carry `managed-by: Helm`, but no release name. A HelmRelease of Flux carries both. |
| Does a dry run show exactly what will happen later? | For manifests, yes, nine objects were the same afterwards. Only on a newly created pod does the cluster add further fields. `kubectl diff` hides values from secrets by itself, `helm` only with `--hide-secret`. |
| How does drain behave in difficult cases? | See below. |
| Does a job survive a restart of k3s? | Yes, on servers and agents. After a restart the node was ready again in 22 seconds. |

On drain in detail:

- If a PodDisruptionBudget blocks, `kubectl drain` retries endlessly, also in a dry run. A time limit is therefore mandatory. When it runs out, the node stays cordoned.
- Drain refuses pods without a controller and pods with `emptyDir` unless given their own switches. With them, the pod or the data is gone afterwards.
- A pod with a local volume stays `Pending` until its node is back. Then it starts with its data.
- In a cluster with one node everything stays `Pending` after drain. There drain is of no use.
- Even with the PodDisruptionBudget respected, 2 of 200 requests failed during draining. The pod is stopped before all nodes have taken it out of load balancing. The application itself must handle this, for example with a `preStop` hook.

Noticed along the way: `kubectl` reads a personal file `kuberc`, which can for example give every query a different namespace without notice. The app switches it off for its own calls.

## Decisions

- **Access:** The app calls `kubectl` and `helm` as programs, as it does with Ansible and Trivy. It states the context and the path of the kubeconfig explicitly on every call. It never uses the user's currently active context, so that no command ends up in the wrong cluster.
- **Foreign kubeconfig:** A kubeconfig can start programs (`exec`). When the cluster is added, the app shows which ones and asks. If the call changes, it asks again. The consent applies to this computer only and is not stored in the workspace.
- **Mix-up:** When the cluster is added, the app remembers the cluster's id. If the context later leads to a different cluster, the app does not query it.
- **Secrets:** The app reads no secrets. Even listing them returns their contents. The only exception is Helm, see the next point.
- **Helm:** Helm stores the state of its releases in secrets. Without that permission the area stays "not checked". Whether the app may use Helm is set by the user per cluster, the default is no. In diffs, values from secrets are always hidden.
- **GitOps:** If ArgoCD or Flux manages an application, the app never changes it directly in the cluster. It opens a merge request and does not merge it. That stays with the user in GitLab.
- **Git server:** GitLab first, also self-hosted. GitHub comes later. The token is in the keyring.
- **Unclear owner:** If it cannot be determined who manages an application, there is no plan for it.
- **Images:** The app only proposes versions that exist in the registry and compares the CVEs beforehand. A jump to a new major version is chosen by the user.
- **Nodes:** One node after the other. The next one only starts when the previous one is ready and the displaced pods are running again. The app never bypasses PodDisruptionBudgets.
- **Permissions:** If a permission is missing, the point is listed under "not checked" or blocks the preflight. The app creates no permissions in the cluster, but shows a suitable ClusterRole to copy.

## Work packages

### 1. Test clusters and connection

k3s on throwaway VMs, once with three nodes and once with one, plus ArgoCD, Flux and a small GitLab-compatible stand-in for tests. On these, answer the questions above and adjust the plan. Then `clusters.yaml`, checking the connection, handling of version skew between `kubectl` and the cluster.

Done when all questions are answered and a test proves that no call is possible without an explicit context.

Implementation:

- `clusters.yaml` holds name, path of the kubeconfig, context, id of the cluster and the permission for Helm. The Git repository is not part of it. It is stated in the objects of ArgoCD and Flux and is read from there in package 4.
- The app refuses a kubeconfig inside the workspace folder, because the folder is meant to be passed on.
- Only one module starts `kubectl`. So far it allows read-only commands exclusively and no query of secrets. `helm` is added with package 6.
- If `kubectl` differs from the cluster by more than one minor version, or if a read permission is missing, this is listed under "not checked". The ClusterRole to copy comes with it.
- The GitLab stand-in works on a real Git repository and refuses merging through the API.

Checked: connection to both clusters with read access and as administrator, plus a wrong port, an invalid token, a missing CA certificate and a login program with and without consent. A merge request in the stand-in reached the cluster through a nested ArgoCD application. There is no user interface yet, it starts with package 2.

### 2. Health

Nodes, failing and constantly restarting pods, unbound volumes, expiring certificates (API server and cert-manager), drift in ArgoCD and Flux, version and end of support of Kubernetes. Rating with a reason as for the servers, same interval. The fill level of volumes stays "not checked", because `nodes/proxy` is too wide a permission for it. It comes from Prometheus in step 4.

Done when every rule has tests for red, yellow, green and "cannot be checked", and the query provably changes nothing in the cluster.

Implementation:

- The query runs at the same interval as the servers and in parallel with them. Only findings and counts are stored, a few kilobytes per query. At most 500 entries of each kind, the rest is counted and reported as not listed.
- Rules: reachability, nodes, applications, pods, volumes, certificates, GitOps and end of support. Thresholds are shared with the servers (restarts, certificates, end of support, age of the data).
- What has only just started does not count as a problem for five minutes. For recurring jobs only the last run counts.
- Volumes are never green, because their fill level is unknown. A cluster with volumes and no other findings is therefore "unknown".
- Certificates that cert-manager renews in time stay green, even if they are only valid for hours.
- EKS, GKE and AKS have their own support periods from the provider. There the point stays "not checked".
- If the cluster has refused a login, the app only queries it again at the push of a button or when the kubeconfig has changed.
- User interface: a tab of its own with list and details, adding and removing, consent to login programs, ClusterRole to copy.
- `kubectl` is not part of the package and must be installed. If it is missing, this is shown at the cluster.

Checked: both test clusters with deliberately broken applications, plus a node switched off and a cordoned node, missing and partly missing permissions and a stopped API server. The bundled ClusterRole is enough for all queries. The regular query made only GET requests. When a cluster is added, a permission check is added that stores nothing in the cluster. Not checked: provider clusters and very large clusters.

### 3. CVEs in images

Group the running images of all pods including init containers by digest and architecture, one SBOM per combination, matching as before. The CVE list shows affected applications next to the servers. Private images with a login are included, the credentials come from the keyring and not from the cluster.

Done when the findings match a direct Trivy run and every image that was not scanned is named.

Implementation:

- The images come from the query of the pods, without a further request to the cluster. Running and waiting pods with init and ephemeral containers are counted, finished ones are not. Each image appears once per digest and architecture, with the applications that use it (at most 20 by name, the rest counted). The name comes from the pod definition, because the runtime sometimes names an image only by its id.
- For multi-arch images the digest in the cluster belongs to the list of all architectures. Trivy is therefore given the platform of the node.
- Not scanned and named are: images that are not yet pulled, images that exist only on the nodes (for example after `k3s ctr images import`), and images on an unknown node.
- Credentials per registry are in the keyring, the workspace holds only their name (`registry:ghcr.io`). They apply to images in clusters and on servers. Trivy gets them as environment variables, not as arguments. The app does not use the Docker and Podman logins on this computer.
- A registry can appear in the cluster under a different name: if the same content is already on the node from a public source, the runtime names that one. For the findings this makes no difference, because the digest is the same.
- Packages that do not come from the distribution of the image (for nginx, for instance, the packages from nginx.org) are left out by Trivy in a direct scan. The SBOM lacks this information. The app therefore also asks for it when the SBOM is created, takes the packages out and names them as not checked. SBOMs from step 1 are created once more for this.
- The reports of the clusters are kept separate from those of the servers, because a cluster may have the same name as a server. In the CVE list a cluster appears as "Cluster NAME", in the details with the applications, the image and the architecture. For this the rating of the cluster has the point "Vulnerabilities" with the same thresholds as for servers.
- "Check CVEs" also works in a workspace without servers.

Checked in the three-node cluster with 19 running images, among them one from a registry with a password and one that exists only on one node: for all 17 images that could be scanned, the findings match a direct `trivy image --platform`, CVE for CVE. The other two are named. Without a login or with a wrong one the registry refuses, and the password appears in no message. Not checked: nodes with ARM (only the way through `--platform` is tested), Windows nodes and registries that require a login through a cloud provider.

### 4. Origin and open merge requests

For each application, determine who manages it: ArgoCD, Flux, Helm or nobody, in this order. What k3s brings along itself is marked separately. For GitOps also repository, path and branch. Assign open merge requests from Renovate and show them next to the CVE.

Done when the assignment is right in all test cases and ambiguous cases are reported as unclear.

Implementation:

- An application is a Deployment, StatefulSet, DaemonSet or CronJob, plus Jobs and Pods without such an owner. Pods of a CronJob count towards the CronJob. The assignment needs no further query in the cluster apart from the HelmCharts of k3s. The permission for that is in the ClusterRole to copy.
- ArgoCD is recognised by `argocd.argoproj.io/tracking-id`, older installations by the label `app.kubernetes.io/instance` if there is an Application of that name. Flux is recognised by the labels of Kustomization and HelmRelease. Helm is recognised by the annotations of the release. k3s is recognised by the marks of its own deployer, Traefik and other charts of k3s by its HelmCharts.
- For each Application, Kustomization and HelmRelease the source is given with repository, path or chart and branch, tag or version. If the object itself is managed from Git (app of apps), that is given as well, up to three levels deep.
- An application is unclear when several tools claim it, when the named object of ArgoCD or Flux is missing or occurs more than once, or when it comes from a Helm chart but is not a release. Unclear applications turn the new point "Origin" yellow.
- The app reads open merge requests from GitLab, with a token from the keyring per server (`gitlab:git.example.org`). The permission `read_api` is enough. If the API is somewhere other than the repositories, its address is part of the entry.
- A merge request belongs to an application when it targets the deployed branch and changes a file under its path. For applications from a chart, the app searches in the repository that the chart defines and also requires the name of the chart in the diff. A merge request for another branch does not count.
- Merge requests appear in the new tab "Applications" of the cluster and in the CVE list under the remedy, if the application uses the affected image. Repositories that the app could not ask are listed under "Origin" as not checked, including those on GitHub.

Checked on both test clusters with a GitLab replica from which ArgoCD and Flux fetch their applications. Recognised correctly: app of apps with a path in Git, app of apps with a chart, Application directly in the cluster, Kustomization, HelmRelease, Helm release, Traefik and the other parts of k3s, CronJob, pod without owner, ArgoCD and Flux themselves as managed by nobody. Reported as unclear: an application claimed by both ArgoCD and Flux, one whose Application has disappeared, and one from `helm template`. Of three merge requests in the style of Renovate, each ended up at its application, and one for another branch at none. Only read requests went to GitLab. Not checked: a real GitLab, merge requests with more than 100 changed files and Flux sources from OCI.

### 5. Merge requests

Plan for a new image or chart version: the change in the file as a diff, fixed CVEs, affected clusters. If a suitable merge request already exists, it is used. After approval the app creates a branch and a merge request, then follows merging and sync and runs the follow-up.

Done when an image update goes through by merge request and ArgoCD, the CVE disappears and the app has changed only the planned line.

Implementation:

- `gitops/plan.py` creates the plan for an application that ArgoCD or Flux deploys from Git. Only lines of the form `image: NAME:TAG` are changed, in YAML files under the path of the application on the deployed branch. Trivy scans the new image beforehand, and the comparison with the running one gives fixed, remaining and new CVEs. Other clusters that deploy the same path are listed in the plan. An open merge request with the same target is used instead of opening a second one. The proposed tag comes from a suitable open merge request, if there is one.
- Plans are kept in the new table `merge_plans`, approval and all later steps in the protocol of the workspace.
- Preflight: the cluster answers and is the same one, origin unchanged, the token may write (permission `api`), files unchanged since the plan, branch free, ArgoCD or Flux without errors. It runs again at execution. If anything new comes up, the app stops.
- Execution: one commit with `start_branch` and the checksum of the last commit, then the merge request with "delete source branch after merge". After that the app reads the change back from GitLab and compares it with the plan. The app cannot merge, there is no call for that.
- Tracking at the interval of the regular query: merged, deployed (new image running, old one no longer), after the next CVE check done, or failed with the CVEs that are still there. If the new image is not running two hours after the merge, it counts as failed. A closed merge request ends the tracking.
- User interface: "Update image by merge request…" in the cluster view under "Applications" and through "Plan remedy…" for CVEs in images. The tab "Merge requests" shows the state per cluster.
- Not yet supported, and explained as such in the plan: chart versions, images in Kustomize (`images:`), Helm values and images pinned by their digest.

Checked in the three-node cluster with the GitLab replica: podinfo 6.7.0 to 6.17.0 in an application with two containers. The plan predicted 155 fixed findings (153 CVEs, some in several packages), 10 remaining and 21 new. After the merge by the user, ArgoCD deployed the image, and the follow-up found all 155 fixed and the 21 new ones as predicted. Plan and follow-up count per CVE and package, so a CVE can be fixed in one package and remain in another. In the app's branch exactly the planned line changed. The second container and a README with the same image stayed untouched. Only one commit and the opening of the merge request went to GitLab, no merge. Without the name of the production workspace the approval is refused. Not checked: a real GitLab and Flux with a real merge.

### 6. Helm and plain manifests

For applications without GitOps: dry run on the server, diff, preflight (permissions, state of the application, blocks, maintenance windows), execution and waiting for the rollout. The diff is computed again directly before execution. If it differs, nothing starts.

Done when a broken image stops the run, the old state keeps running and no value from a secret is in the protocol.

Implementation:

- `direct/plan.py` plans a new image tag for applications that nobody or Helm manages. With Helm a new chart version is possible as well. Under ArgoCD or Flux the plan points to the merge request. For k3s and an unclear owner there is no plan.
- Plain manifests: a strategic merge patch on a Deployment, StatefulSet or DaemonSet, only for the containers with the old image. The dry run is computed by the server (`--dry-run=server`). The diff compares the object before and after, without the fields that the cluster writes itself. If the application was applied with `kubectl apply`, the plan says that applying it again reverts the change.
- Helm: `helm upgrade --reset-then-reuse-values` with `--set-string` only for the values that set the image (`repository` and `tag`, with or without `registry`, or a whole `image` value). Helm does not store where the chart comes from. The user enters the repository or the `oci://` address once, after that the app proposes it. Helm runs with empty settings of its own, the user's repositories and logins do not apply. Only when the user allows Helm for the cluster (button "Allow Helm") does the app read releases.
- Secrets: in the dry run `--hide-secret` hides them, in the diff objects of kind Secret are left out entirely, and the plan names only their names. Of the values of a release only the paths for the image go into the plan.
- Preflight: cluster, owner, block and maintenance window from `policies.yaml` (clusters are listed there by their name, like servers), permissions via `auth can-i` in the namespace, state of the affected workloads and a new dry run that must give the same diff.
- Execution: directly before it the dry run runs once more. If the diff differs, nothing starts. The patch carries the `resourceVersion` of the object just checked, so the cluster refuses a change in between. After that the app queries the rollout every five seconds: pods that have been stuck in `ImagePullBackOff`, `CrashLoopBackOff` or similar since the change end the wait at once as failed. Nothing is rolled back, the old pods keep running. After ten minutes without completion the rollout counts as failed. It is done when all pods are updated and available and the new image is running, the old one no longer.
- If the app is closed while waiting, the regular query checks the rollout to the end. If it was closed before the change was sent, the protocol says that the result is unknown.
- After a failed update the workload or the values hold the new tag, the running pods the old one. The next plan then replaces the tag of the same image, and the diff shows what is really there.
- User interface: the same dialog as in package 5, for Helm with a choice between image tag and chart version and the field for the chart source. The tab "Changes" shows merge requests and direct changes together.

Checked in the three-node cluster with a chart of our own whose secret contains a known password:

- A tag that does not exist stopped the Helm upgrade after 17 seconds. Both old pods kept running, the new one hung in `ImagePullBackOff`. The same with a plain Deployment after 43 seconds.
- After that a valid tag could be planned and rolled out from the running image.
- The password was neither in plain text nor in Base64 in the database or any other file of the app.
- With read access the missing permissions blocked. A block in `policies.yaml` blocked, and without the name of the production workspace there was no approval.
- The app was killed after sending the change. The tracking then found the rollout finished and closed the entry.
- An upgrade of podinfo 6.7.0 to 6.17.0 from the public chart repository went through in 13 seconds, and a new chart version gave the expected diff with labels and image.

Not checked: charts with dependencies on other charts, charts from an OCI registry with a login, StatefulSets and DaemonSets in a real cluster (only in tests) and rollouts that may take longer than ten minutes.

### 7. Operating system of the nodes

Match nodes to the servers in the inventory. Per node: preflight including PodDisruptionBudgets, free capacity and local volumes, then cordon, drain, update as in step 2, restart, uncordon, follow-up. If something gets stuck, the run stops and the app shows which nodes are still cordoned. This must be visible even after a crash of the app. Pods without a controller and data in `emptyDir` that will be lost are named one by one in the plan before approval. With only one node, drain is skipped and the plan names the outage.

Done when a rolling kernel update runs over three nodes while a test application with a `preStop` hook answers without interruption, and a blocking PodDisruptionBudget stops the run cleanly.

Implementation:

- `nodes/drain.py` matches a server to a node when exactly one node of an added cluster fits: by name (also without the domain) or by an address the node reports, compared with `ansible_host`. The match goes into the plan when it is created, together with the id of the cluster and the number of its nodes. If the cluster has become a different one in the meantime, nothing starts.
- For such servers the preflight of an update from step 2 gets the check "Node": block and maintenance window of the cluster from `policies.yaml`, permissions for cordon and eviction, PodDisruptionBudgets of the pods on the node, free capacity of the other nodes by requests, and pods with a local volume (`local`, `hostPath` or a PersistentVolume with node affinity, for instance from local-path). A budget that never allows an eviction blocks. One that allows none at the moment is a warning. The preflight names pods without a controller and workloads with `emptyDir` one by one, each as a point of its own. With only one node it names the outage, and drain is skipped.
- Run per node in `change/rollout.py`: preflight, comparison with the approval, entry in the protocol, cordon, drain, update, restart, follow-up on the server, uncordon. After that the run waits until the node is ready after the restart with a new boot id and all workloads whose pods had to move are fully available again. Only then does the next node start. If the API does not answer in between, because the node carries it itself, the run keeps waiting, for ten minutes at most.
- Drain runs with `--ignore-daemonsets`, `--delete-emptydir-data` and `--force`, the last two only because the plan named the affected pods beforehand, and with a time limit of five minutes. The app refuses `--disable-eviction`, so PodDisruptionBudgets always apply. If a budget holds up the eviction until the time limit, the run ends with the name of the pod, and the node stays cordoned. The same applies if the follow-up fails or the node does not become ready again. A node that was already cordoned before stays so.
- The entry "cordoned" is in the protocol before cordon is sent. The cluster view shows all nodes that the app cordoned and did not uncordon, also after a crash. The note disappears when a later query of the cluster finds the node uncordoned, for instance after a manual `kubectl uncordon`. The app itself does not uncordon a node after an abort.
- If a workload moves to the next node during the drain of the first one, it is nothing new there if it was listed in the same approval at a node of the same cluster. If something turns up that was in none of the preflights, a new approval is needed.
- The read role may also read PersistentVolumes. For writing, `cordon`, `uncordon` and `drain` are added to the `Writer`.

Checked in the three-node cluster (one server, two agents) with a test application of three replicas with a readiness probe, a `preStop` hook and a PodDisruptionBudget that requires two available pods, plus a pod without a controller and an application with a local-path volume:

- Rolling kernel update over all three nodes from 6.8.0-155 to 6.8.0-163, each node with drain, restart and uncordon, a little over six minutes in total. Meanwhile a client outside the cluster queried through the NodePort every 50 milliseconds, like a load balancer: it skips a node that does not accept a connection. Result over 567 seconds: 10690 responses, none failed. 123 times a node did not accept a connection because it was restarting. Without such a front end that skips nodes, clients see the restarts.
- The preflight named the pod without a controller, the workloads with `emptyDir` and the application with a local volume. The pod without a controller was gone afterwards. The application with a local volume ran again on its node after the node was back.
- A PodDisruptionBudget that lets no pod go blocked the preflight, and no approval was possible.
- A budget that allows no eviction at the moment was a warning. After approval, drain stopped at the time limit (shortened to 30 seconds for the acceptance). The update did not start, the node stayed cordoned, and the app showed it as cordoned, also in a newly started process. After a manual `kubectl uncordon` and a new query the note disappeared.

Not checked: clusters with several servers for the API, nodes that do not run Ubuntu, and provider clusters whose nodes cannot be reached by SSH.

### 8. User interface and acceptance

Clusters in the overview, details, CVE list, plans and protocol. The user interface grows along from package 2, here follow polishing and acceptance.

Done when the kTLS case on the nodes of a cluster and an image update by merge request go through in the user interface alone, in two workspaces, one of them production.

Implementation:

- Server details: if a server is a node of an added cluster, it says "Node: k1 in drei". An update of this server drains the node first.
- Protocol: for nodes the details show cordoning and draining, uncordoning or "still cordoned", and for a single node that there was no drain.
- Progress: "draining the node" and "uncordoning the node" appear only when that actually happens. A single node is neither cordoned nor uncordoned.
- Merge plan: the numbers count per CVE and package as before. In the list below, each CVE appears only once, even if it is fixed in several packages.
- Credentials: the note on the GitLab token now names both permissions. `read_api` is enough for reading, opening merge requests needs `api`.

Checked on 2026-12-22 through the user interface only, with a script that operates the buttons, fields and dialogs of the app. Outside the app ran the setup of the VMs and clusters, the workspaces with their inventory, a GitLab replica with an ArgoCD application, and the merge that the user otherwise does in GitLab. The nodes ran Debian 13 with kernel 6.12.38, because there is still no kernel for Ubuntu 24.04 that fixes CVE-2026-145930.

- Test environment with the cluster "eins" of one node: cluster added through the dialog, CVE found in the list, module `tls` blocked. Then an update with restart. The preflight named the outage, and drain was skipped. After the restart 6.12.122 was running, and the app removed the block itself.
- Production with the cluster "drei" of three nodes: block on all three, then the rolling update with drain, restart and uncordon, one node after the other, a little over eight minutes in total. Afterwards all three ran 6.12.122, none was cordoned, the blocks were removed, and the CVE was no longer in the list. Approvals worked only with the name of the workspace. The job bar showed the results of both workspaces side by side.
- In both workspaces the security updates were planned (69 packages, among them the kernel), not only the kernel package: the script missed the option "Only these packages" because it clicked in the middle of the button, next to the short label.
- Merge request in production: GitLab token entered through the dialog, the application chosen in the cluster and podinfo 6.7.0 to 6.17.0 planned. The plan named 155 fixed, 10 remaining and 21 new findings. Approval only with the name, and in the branch exactly the line with the image changed. After the merge in GitLab and the deployment by ArgoCD, the tab "Changes" showed "done, vulnerabilities fixed: 155". The app merged nothing.

Not checked: a merge request in a non-production workspace with Flux, a real GitLab, and a user interface on a real screen instead of the rendering without a window.

## Order

1 to 4 only read. Then 5, 6 and 7. Each package is usable on its own. If the nodes are urgent, 7 can come directly after 2.

## Tests

- Unit tests with recorded responses from the test cluster
- Runs on k3s in VMs. Other distributions such as RKE2 or kubeadm count as unchecked until then
- Failure cases: connection lost, app closed, permission revoked, drain hangs, node does not come back, merge request closed, sync fails
- Real clusters only after all failure cases, and at first read-only

## Limits

- The app cannot see whether an application works correctly in its own terms after the update. It checks rollout, pods and restarts.
- The matching finds software that was not installed through packages in the image only in part.
- The state of external services such as databases or load balancers at the provider is left out.
