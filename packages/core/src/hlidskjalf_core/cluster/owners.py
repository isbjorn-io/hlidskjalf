# SPDX-License-Identifier: Apache-2.0
"""Who manages an application: ArgoCD, Flux, Helm, k3s itself or nobody.

The order matters. A chart that ArgoCD renders carries Helm's labels, and a
HelmRelease of Flux is a Helm release too. Whatever is ambiguous is reported as
unclear, because a wrong owner would later lead to a change in the wrong place.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from hlidskjalf_core.cluster.models import Owner, Place
from hlidskjalf_core.text import Text

ARGO, FLUX, HELM, K3S, NOBODY, UNCLEAR = "ArgoCD", "Flux", "Helm", "k3s", "", "unclear"

_TRACKING = "argocd.argoproj.io/tracking-id"
_INSTANCE = "app.kubernetes.io/instance"
_KUSTOMIZATION = "kustomize.toolkit.fluxcd.io"
_HELM_RELEASE = "helm.toolkit.fluxcd.io"
_RELEASE = "meta.helm.sh/release-name"
_RELEASE_NAMESPACE = "meta.helm.sh/release-namespace"
_MANAGED_BY = "app.kubernetes.io/managed-by"
# Written by k3s for what it deploys from its own manifests and charts.
_K3S = ("objectset.rio.cattle.io/id", "objectset.rio.cattle.io/hash")

Items = list[dict[str, Any]]
_KINDS = {"GitRepository": "git", "HelmRepository": "helm", "OCIRepository": "oci"}


class Inventory:
    """The GitOps objects of a cluster, to look up owners and their sources."""

    def __init__(
        self,
        argo: Items | None,
        kustomizations: Items | None,
        helm_releases: Items | None,
        sources: dict[str, Items],
        k3s_charts: Items = (),
    ) -> None:
        # None: not readable. Then an owner is known by name only.
        self.argo = None if argo is None else {_key(item): item for item in argo}
        self.kustomizations = _by_key(kustomizations)
        self.helm_releases = _by_key(helm_releases)
        self.sources = {
            (kind, _key(item)): item for kind, items in sources.items() for item in items
        }
        # Releases that k3s installs from a HelmChart: namespace and name of the release.
        self.k3s_releases = {_k3s_release(item) for item in k3s_charts}


def owner(item: dict, found: Inventory, depth: int = 0) -> Owner:
    """The owner of a workload, a pod without one, or an object of ArgoCD or Flux."""
    meta = item.get("metadata") or {}
    labels, notes = meta.get("labels") or {}, meta.get("annotations") or {}
    namespace = meta.get("namespace", "")
    candidates: list[tuple[str, Owner]] = []
    if tracking := notes.get(_TRACKING):
        candidates.append((ARGO, _argo(*_tracked_app(tracking), found, depth)))
    elif (instance := labels.get(_INSTANCE)) and _argo_apps(instance, "", found):
        # Older installations track by label instead of annotation.
        candidates.append((ARGO, _argo(instance, "", found, depth)))
    if name := labels.get(f"{_KUSTOMIZATION}/name"):
        key = f"{labels.get(f'{_KUSTOMIZATION}/namespace', namespace)}/{name}"
        candidates.append((FLUX, _kustomization(key, found, depth)))
    if name := labels.get(f"{_HELM_RELEASE}/name"):
        key = f"{labels.get(f'{_HELM_RELEASE}/namespace', namespace)}/{name}"
        candidates.append((FLUX, _helm_release(key, found, depth)))
    if len(candidates) > 1:
        tools = ", ".join(tool for tool, _ in candidates)
        return _unclear(Text("Claimed by several tools: {tools}", tools=tools))
    if candidates:
        return candidates[0][1]
    if any(key in notes or key in labels for key in _K3S):
        return Owner(tool=K3S, name=notes.get("objectset.rio.cattle.io/owner-name", ""))
    if release := notes.get(_RELEASE):
        name = f"{notes.get(_RELEASE_NAMESPACE, namespace)}/{release}"
        chart = labels.get("helm.sh/chart", "")
        if name in found.k3s_releases:
            return Owner(tool=K3S, kind="HelmChart", name=name, chart=chart)
        return Owner(tool=HELM, kind="Release", name=name, chart=chart)
    if labels.get(_MANAGED_BY) == "Helm":
        # Rendered from a chart, but not installed as a release, for example by "helm template".
        return _unclear(Text("Made from a Helm chart, but not installed as a release."))
    return Owner(tool=NOBODY)


def _argo_apps(name: str, namespace: str, found: Inventory) -> list[str]:
    """Without a namespace the application is in the one of ArgoCD itself."""
    if found.argo is None:
        return []
    if namespace:
        return [key for key in (f"{namespace}/{name}",) if key in found.argo]
    return [key for key in found.argo if key.split("/", 1)[1] == name]


def _argo(name: str, namespace: str, found: Inventory, depth: int) -> Owner:
    if found.argo is None:
        return Owner(
            tool=ARGO, kind="Application", name=f"{namespace}/{name}" if namespace else name
        )
    keys = _argo_apps(name, namespace, found)
    if not keys:
        return _unclear(
            Text("ArgoCD names the application {name}, which does not exist.", name=name)
        )
    if len(keys) > 1:
        return _unclear(
            Text("ArgoCD names the application {name}, which exists several times.", name=name)
        )
    key = keys[0]
    app = found.argo[key]
    spec = app.get("spec") or {}
    sources = spec.get("sources") or ([spec["source"]] if spec.get("source") else [])
    places = [
        Place(
            kind="helm" if source.get("chart") else "git",
            repo=source.get("repoURL", ""),
            path=source.get("path", ""),
            revision=source.get("targetRevision", ""),
            chart=source.get("chart", ""),
        )
        for source in sources
    ]
    return Owner(
        tool=ARGO,
        kind="Application",
        name=key,
        sources=places,
        defined_in=_defined_in(app, found, depth),
    )


def _kustomization(key: str, found: Inventory, depth: int) -> Owner:
    if found.kustomizations is None:
        return Owner(tool=FLUX, kind="Kustomization", name=key)
    item = found.kustomizations.get(key)
    if item is None:
        return _unclear(
            Text("Flux names the Kustomization {name}, which does not exist.", name=key)
        )
    spec = item.get("spec") or {}
    reference = spec.get("sourceRef") or {}
    source = _source(reference, key, found)
    place = Place(
        kind=_KINDS.get(reference.get("kind", ""), ""),
        repo=_url(source),
        path=spec.get("path", ""),
        revision=_revision(source),
    )
    return Owner(
        tool=FLUX,
        kind="Kustomization",
        name=key,
        sources=[place],
        defined_in=_defined_in(item, found, depth),
    )


def _helm_release(key: str, found: Inventory, depth: int) -> Owner:
    if found.helm_releases is None:
        return Owner(tool=FLUX, kind="HelmRelease", name=key)
    item = found.helm_releases.get(key)
    if item is None:
        return _unclear(Text("Flux names the HelmRelease {name}, which does not exist.", name=key))
    chart = ((item.get("spec") or {}).get("chart") or {}).get("spec") or {}
    reference = chart.get("sourceRef") or {}
    source = _source(reference, key, found)
    place = Place(
        kind=_KINDS.get(reference.get("kind", ""), ""),
        repo=_url(source),
        chart=chart.get("chart", ""),
        revision=chart.get("version", ""),
    )
    return Owner(
        tool=FLUX,
        kind="HelmRelease",
        name=key,
        sources=[place],
        defined_in=_defined_in(item, found, depth),
    )


# An app of apps of apps is common. Deeper chains, or loops, are not followed.
DEPTH = 3


def _defined_in(item: dict, found: Inventory, depth: int) -> Owner | None:
    """Where an object of ArgoCD or Flux is itself defined, for example an app of apps."""
    if depth >= DEPTH or not _managed(item):
        return None
    defined = owner(item, found, depth + 1)
    return defined if defined.tool in (ARGO, FLUX, UNCLEAR) else None


def _managed(item: dict) -> bool:
    meta = item.get("metadata") or {}
    labels, notes = meta.get("labels") or {}, meta.get("annotations") or {}
    return _TRACKING in notes or f"{_KUSTOMIZATION}/name" in labels


def _source(reference: dict, key: str, found: Inventory) -> dict:
    namespace = reference.get("namespace") or key.split("/")[0]
    return found.sources.get(
        (reference.get("kind", ""), f"{namespace}/{reference.get('name')}"), {}
    )


def _url(source: dict) -> str:
    return (source.get("spec") or {}).get("url", "")


def _revision(source: dict) -> str:
    ref = (source.get("spec") or {}).get("ref") or {}
    return next(
        (ref[key] for key in ("branch", "tag", "semver", "commit", "name") if ref.get(key)), ""
    )


def _unclear(reason: Text) -> Owner:
    return Owner(tool=UNCLEAR, doubt=reason)


def _tracked_app(tracking: str) -> tuple[str, str]:
    """ "team_shop:apps/Deployment:web/shop" names the application shop in the namespace team."""
    app = tracking.split(":", 1)[0]
    namespace, _, name = app.rpartition("_")
    return name, namespace


def _key(item: dict) -> str:
    meta = item["metadata"]
    return f"{meta.get('namespace', '')}/{meta['name']}"


def _k3s_release(chart: dict) -> str:
    meta = chart["metadata"]
    namespace = (chart.get("spec") or {}).get("targetNamespace") or meta.get("namespace", "")
    return f"{namespace}/{meta['name']}"


def _by_key(items: Items | None) -> dict[str, dict] | None:
    return None if items is None else {_key(item): item for item in items}


def normalized(url: str) -> str:
    """The same repository, written in different ways: host/group/project."""
    text = url.strip().lower()
    if found := re.match(r"^[\w.-]+@([\w.-]+):(.+)$", text):
        text = f"{found[1]}/{found[2]}"
    text = re.sub(r"^[a-z+]+://", "", text)
    text = re.sub(r"^[^/@]+@", "", text)
    return text.removesuffix("/").removesuffix(".git")


def apps(items: Iterable[tuple[str, dict]], found: Inventory) -> dict[str, Owner]:
    return {name: owner(item, found) for name, item in items}
