"""AndroidManifest.xml parser for component exposure & DeepLink context mapping.

Uses only the Python standard library (`xml.etree.ElementTree`) and gracefully
handles missing or partially malformed manifests.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass(slots=True)
class DeepLinkSpec:
    scheme: str = ""
    host: str = ""
    port: str = ""
    path: str = ""
    path_prefix: str = ""
    path_pattern: str = ""

    def to_uri_pattern(self) -> str:
        s = self.scheme or "*"
        h = self.host or "*"
        port = f":{self.port}" if self.port else ""
        p = self.path or self.path_prefix or self.path_pattern or ""
        return f"{s}://{h}{port}{p}"

    def to_dict(self) -> dict[str, str]:
        return {
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "path_prefix": self.path_prefix,
            "path_pattern": self.path_pattern,
            "pattern": self.to_uri_pattern(),
        }


@dataclass(slots=True)
class ManifestComponent:
    component_type: str
    class_name: str
    exported: bool
    exported_source: str  # "explicit" | "implicit_intent_filter" | "default_false"
    permission: str = ""
    read_permission: str = ""
    write_permission: str = ""
    authorities: str = ""
    grant_uri_permissions: bool = False
    path_permissions: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    deeplinks: list[DeepLinkSpec] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_type": self.component_type,
            "class_name": self.class_name,
            "exported": self.exported,
            "exported_source": self.exported_source,
            "permission": self.permission,
            "read_permission": self.read_permission,
            "write_permission": self.write_permission,
            "authorities": self.authorities,
            "grant_uri_permissions": self.grant_uri_permissions,
            "path_permissions": self.path_permissions,
            "actions": self.actions,
            "deeplinks": [d.to_dict() for d in self.deeplinks],
        }


@dataclass(slots=True)
class ManifestInfo:
    package_name: str = ""
    target_sdk_version: int | None = None
    min_sdk_version: int | None = None
    debuggable: bool = False
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config: str = ""
    components: list[ManifestComponent] = field(default_factory=list)
    class_index: dict[str, ManifestComponent] = field(default_factory=dict)

    @property
    def exported_components(self) -> list[ManifestComponent]:
        return [c for c in self.components if c.exported]

    @property
    def has_grant_uri_provider(self) -> bool:
        return any(c.component_type == "provider" and c.grant_uri_permissions for c in self.components)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "target_sdk_version": self.target_sdk_version,
            "min_sdk_version": self.min_sdk_version,
            "debuggable": self.debuggable,
            "allow_backup": self.allow_backup,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "network_security_config": self.network_security_config,
            "total_components": len(self.components),
            "exported_components_count": len(self.exported_components),
            "exported_components": [c.to_dict() for c in self.exported_components],
        }


def _attr(elem: ET.Element, name: str) -> str:
    return elem.attrib.get(f"{ANDROID_NS}{name}", elem.attrib.get(name, "")).strip()


def _parse_bool(val: str) -> bool | None:
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def _resolve_class_name(raw_name: str, package_name: str) -> str:
    if not raw_name:
        return ""
    if raw_name.startswith("."):
        return f"{package_name}{raw_name}" if package_name else raw_name.lstrip(".")
    if "." not in raw_name and package_name:
        return f"{package_name}.{raw_name}"
    return raw_name


_GRADLE_NAMESPACE_RE = re.compile(
    r"""\b(?:namespace|applicationId)\s*(?:=\s*)?["']([A-Za-z_][A-Za-z0-9_.]*)["']"""
)


def _infer_gradle_namespace(manifest_path: Path) -> str:
    """Resolve AGP 8.0+ `namespace` / `applicationId` from ancestor `build.gradle(.kts)` when Manifest omits `package`."""
    cur = manifest_path.resolve().parent
    for _ in range(4):
        for gname in ("build.gradle.kts", "build.gradle"):
            gp = cur / gname
            if gp.is_file():
                try:
                    gtxt = gp.read_text(encoding="utf-8", errors="ignore")[:32_000]
                except OSError:
                    continue
                m = _GRADLE_NAMESPACE_RE.search(gtxt)
                if m:
                    return m.group(1).strip()
        if cur.parent == cur:
            break
        cur = cur.parent
    return ""


def parse_android_manifest(manifest_path: Path | None) -> ManifestInfo:
    """Parse AndroidManifest.xml into structured security & component metadata."""
    info = ManifestInfo()
    if manifest_path is None or not manifest_path.is_file():
        return info

    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except (ET.ParseError, OSError):
        return info

    info.package_name = root.attrib.get("package", "").strip() or _infer_gradle_namespace(manifest_path)
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        tsdk = _attr(uses_sdk, "targetSdkVersion")
        msdk = _attr(uses_sdk, "minSdkVersion")
        if tsdk.isdigit():
            info.target_sdk_version = int(tsdk)
        if msdk.isdigit():
            info.min_sdk_version = int(msdk)
    app = root.find("application")
    if app is None:
        return info

    info.debuggable = _parse_bool(_attr(app, "debuggable")) is True
    info.allow_backup = _parse_bool(_attr(app, "allowBackup"))
    info.uses_cleartext_traffic = _parse_bool(_attr(app, "usesCleartextTraffic"))
    info.network_security_config = _attr(app, "networkSecurityConfig")

    for tag in COMPONENT_TAGS:
        for elem in app.findall(tag):
            raw_cls = _attr(elem, "targetActivity") if tag == "activity-alias" else _attr(elem, "name")
            cls_name = _resolve_class_name(raw_cls, info.package_name)
            if not cls_name:
                continue

            intent_filters = elem.findall("intent-filter")
            raw_exported = _attr(elem, "exported")
            parsed_exported = _parse_bool(raw_exported)
            if parsed_exported is not None:
                exported = parsed_exported
                exported_source = "explicit"
            elif intent_filters:
                exported = True
                exported_source = "implicit_intent_filter"
            else:
                exported = False
                exported_source = "default_false"

            actions: list[str] = []
            deeplinks: list[DeepLinkSpec] = []
            for flt in intent_filters:
                for act in flt.findall("action"):
                    aname = _attr(act, "name")
                    if aname and aname not in actions:
                        actions.append(aname)
                flt_schemes: list[str] = []
                flt_auths: list[tuple[str, str]] = []
                flt_paths: list[tuple[str, str, str]] = []
                has_data_tag = False
                for data in flt.findall("data"):
                    s = _attr(data, "scheme")
                    h = _attr(data, "host")
                    pt = _attr(data, "port")
                    p = _attr(data, "path")
                    pp = _attr(data, "pathPrefix")
                    ppat = _attr(data, "pathPattern")
                    if not (s or h or pt or p or pp or ppat):
                        continue
                    has_data_tag = True
                    if s and s not in flt_schemes:
                        flt_schemes.append(s)
                    if (h or pt) and (h, pt) not in flt_auths:
                        flt_auths.append((h, pt))
                    if (p or pp or ppat) and (p, pp, ppat) not in flt_paths:
                        flt_paths.append((p, pp, ppat))
                if has_data_tag:
                    eff_schemes = flt_schemes or [""]
                    eff_auths = flt_auths or [("", "")]
                    eff_paths = flt_paths or [("", "", "")]
                    seen_flt = {d.to_uri_pattern() for d in deeplinks}
                    for s in eff_schemes:
                        for h, pt in eff_auths:
                            for p, pp, ppat in eff_paths:
                                dl = DeepLinkSpec(
                                    scheme=s,
                                    host=h,
                                    port=pt,
                                    path=p,
                                    path_prefix=pp,
                                    path_pattern=ppat,
                                )
                                pat_str = dl.to_uri_pattern()
                                if pat_str not in seen_flt:
                                    deeplinks.append(dl)
                                    seen_flt.add(pat_str)

            grant_uri = _parse_bool(_attr(elem, "grantUriPermissions")) is True or bool(
                elem.findall("grant-uri-permission")
            )
            path_perms: list[str] = []
            for pp in elem.findall("path-permission"):
                p_val = _attr(pp, "path") or _attr(pp, "pathPrefix") or _attr(pp, "pathPattern")
                if p_val:
                    path_perms.append(p_val)
            for gp in elem.findall("grant-uri-permission"):
                g_val = _attr(gp, "path") or _attr(gp, "pathPrefix") or _attr(gp, "pathPattern")
                if g_val and g_val not in path_perms:
                    path_perms.append(g_val)

            comp = ManifestComponent(
                component_type=tag,
                class_name=cls_name,
                exported=exported,
                exported_source=exported_source,
                permission=_attr(elem, "permission"),
                read_permission=_attr(elem, "readPermission"),
                write_permission=_attr(elem, "writePermission"),
                authorities=_attr(elem, "authorities"),
                grant_uri_permissions=grant_uri,
                path_permissions=path_perms,
                actions=actions,
                deeplinks=deeplinks,
            )
            info.components.append(comp)
            prev = info.class_index.get(cls_name)
            if prev is None:
                info.class_index[cls_name] = comp
            else:
                if comp.exported and not prev.exported:
                    prev.exported = True
                    prev.exported_source = comp.exported_source
                for act in comp.actions:
                    if act not in prev.actions:
                        prev.actions.append(act)
                existing_pats = {d.to_uri_pattern() for d in prev.deeplinks}
                for dl in comp.deeplinks:
                    if dl.to_uri_pattern() not in existing_pats:
                        prev.deeplinks.append(dl)
                        existing_pats.add(dl.to_uri_pattern())

    return info
