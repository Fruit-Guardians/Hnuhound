"""Unit tests for Hnuhound v2.2.0: RN JS Bundle Scanner, Runtime-Perm Noise Fix & Business API Surface."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess


class TestV220RnBundleAndApiSurface(unittest.TestCase):
    def test_android_runtime_permissions_excluded_from_access_control_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "com" / "acme" / "shop"
            src.mkdir(parents=True)
            (src / "CalendarAndLocation.java").write_text(
                """package com.acme.shop;
import android.Manifest;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
public class CalendarAndLocation {
    public void checkPermissionAndAddCalendarEvent() {
        if (hasPermission(Manifest.permission.WRITE_CALENDAR)) {
            addEventToCalendar();
        }
    }
    public void requestLocationForAddress() {
        if (hasPermission(Manifest.permission.ACCESS_FINE_LOCATION)) {
            fetchGpsLocation();
        }
    }
    public void onPermissionRequest(PermissionRequest request) {
        if (hasPermission("android.webkit.resource.AUDIO_CAPTURE")) {
            request.grant(request.getResources());
        }
    }
    public boolean deleteOrderIfOwner(String orderId, String currentUid) {
        if (isOwner(orderId, currentUid)) {
            return true;
        }
        return false;
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(Path(tmp), languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # Calendar, Location, and WebChromeClient runtime permissions must NOT pollute access_control_gate!
            self.assertNotIn("CalendarAndLocation.checkPermissionAndAddCalendarEvent", by_sym)
            self.assertNotIn("CalendarAndLocation.requestLocationForAddress", by_sym)
            self.assertNotIn("CalendarAndLocation.onPermissionRequest", by_sym)

            # Real ownership / authorization check IS tagged as access_control_gate!
            self.assertIn("CalendarAndLocation.deleteOrderIfOwner", by_sym)
            self.assertIn("access_control_gate", by_sym["CalendarAndLocation.deleteOrderIfOwner"].signals)

    def test_large_minified_rn_js_bundles_produce_nodes_and_api_surface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "aiguide_rn_cache"
            cache.mkdir()
            # Simulate a >600KB single-line minified Metro RN JS bundle (previously 0 nodes!)
            padding = "var _p=0;" * 70_000  # ~630 KB
            bundle_code = (
                "__d(function(g,r,i,a,m,e,d){"
                "const NativeModules=r(1).NativeModules;"
                "const TurboModuleRegistry=r(2).TurboModuleRegistry;"
                "const authMod=TurboModuleRegistry.getEnforcing('MiShopAuth');"
                "function askGuide(uid,prompt){"
                "NativeModules.AiGuideBridge.openSession(uid,prompt);"
                "return fetch('/aiguide/v1/chat/recommend',{method:'POST',"
                "headers:{'Authorization':token,'X-Sign':makeSign(uid)},"
                "body:JSON.stringify({userId:uid,orderId:oid,prompt:prompt})});}"
                "function shareDevice(did,hid){"
                "return fetch('/miot/v1/device/share',{method:'POST',body:JSON.stringify({deviceId:did,homeId:hid,guest:1})});}"
                + padding
                + "},0,[1,2]);"
            )
            (cache / "aiguide.android.bundle").write_text(bundle_code, encoding="utf-8")
            (cache / "aiguide_feature.bundle.js").write_text(
                "__d(function(g,r,i,a,m,e,d){"
                "const SIGN_KEY='hardcoded_rn_sign_secret_123';"
                "function redeemCoupon(cid,uid){return axios.post('/api/v2/coupon/redeem',{couponId:cid,userId:uid,amount:0});}"
                "},1,[]);",
                encoding="utf-8",
            )

            out_dir = root / "out_rn"
            rc = cli_main(["--sources", str(cache), "--languages", "js", "--no-git-churn", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            nodes = json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))
            api_surf = json.loads((out_dir / "api_surface.json").read_text(encoding="utf-8"))
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")

            # Both RN bundles scanned (neither skipped nor size-truncated!)
            self.assertEqual(summary["stats"]["js_ts_files_scanned"], 2)
            self.assertGreaterEqual(len(nodes), 4, f"Expected RN bundle nodes, got {len(nodes)}")
            all_sigs = {s for n in nodes for s in n["signals"]}
            self.assertIn("rn_native_bridge", all_sigs)
            self.assertIn("business_api_surface", all_sigs)
            self.assertIn("api_auth_sign", all_sigs)

            # api_surface.json extracts endpoints, RN NativeModules, and hardcoded secret
            ep_paths = {e["endpoint"] for e in api_surf["endpoints"]}
            self.assertIn("/aiguide/v1/chat/recommend", ep_paths)
            self.assertIn("/miot/v1/device/share", ep_paths)
            self.assertIn("/api/v2/coupon/redeem", ep_paths)
            bridges = {b["bridge"] for b in api_surf["rn_native_bridges"]}
            self.assertIn("AiGuideBridge.openSession", bridges)
            self.assertIn("MiShopAuth", bridges)
            self.assertGreaterEqual(api_surf["signing_sites_count"], 1)
            self.assertIn("## Business API & Dynamic-Testing Surface", report_md)

    def test_java_business_api_surface_four_categories_and_signing_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources" / "com" / "acme" / "api"
            src.mkdir(parents=True)
            (src / "ShopApiService.java").write_text(
                """package com.acme.api;
import retrofit2.Call;
import retrofit2.http.*;
public interface ShopApiService {
    @GET("/api/v1/address/detail")
    Call<String> getAddressDetail(@Query("userId") String userId, @Query("addressId") String addressId);

    @POST("/api/v1/order/refund")
    Call<String> submitRefund(@Field("orderId") String orderId, @Field("payStatus") int payStatus, @Field("amount") long amount);

    @POST("/miot/v1/home/shareDevice")
    Call<String> shareDevice(@Field("homeId") String homeId, @Field("deviceId") String deviceId, @Field("targetUid") String targetUid, @Field("role") String role);
}
""",
                encoding="utf-8",
            )
            (src / "RequestSigner.java").write_text(
                """package com.acme.api;
import java.security.MessageDigest;
public class RequestSigner {
    private static final String APP_SECRET = "client_embedded_secret_987654";
    public String generateSign(String body) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest((body + APP_SECRET).getBytes()));
    }
}
""",
                encoding="utf-8",
            )

            out_dir = root / "out_java"
            rc = cli_main(["--sources", str(root / "sources"), "--languages", "java", "--no-git-churn", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            api_surf = json.loads((out_dir / "api_surface.json").read_text(encoding="utf-8"))
            by_ep = {e["endpoint"]: e for e in api_surf["endpoints"]}

            self.assertIn("/api/v1/address/detail", by_ep)
            self.assertIn("idor_authz", by_ep["/api/v1/address/detail"]["categories"])
            self.assertIn("addressId", by_ep["/api/v1/address/detail"]["idor_id_params"])

            self.assertIn("/api/v1/order/refund", by_ep)
            self.assertIn("state_machine", by_ep["/api/v1/order/refund"]["categories"])
            self.assertIn("amount", by_ep["/api/v1/order/refund"]["client_trust_params"])

            self.assertIn("/miot/v1/home/shareDevice", by_ep)
            self.assertIn("device_sharing_acl", by_ep["/miot/v1/home/shareDevice"]["categories"])

            sign_flags = {f for s in api_surf["signing_and_auth_sites"] for f in s["flags"]}
            self.assertIn("client_hardcoded_secret", sign_flags)
            self.assertIn("weak_hash_signature", sign_flags)
            self.assertIn("missing_nonce_or_timestamp", sign_flags)


if __name__ == "__main__":
    unittest.main()
