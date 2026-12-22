"""Unit tests for Hnuhound v2.3.0: Arbitrary File Write K3 (saveFile), DCIM & UI Extra Filters, MiRN & Plugin Host-Manifest Tip."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import render_markdown_report, run_preprocess


class TestV230StorageDcimMirnFixes(unittest.TestCase):
    def test_storage_savefile_k3_violated_vs_fixed_dcim_image_save_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "com" / "acme" / "mifi"
            src.mkdir(parents=True)
            (src / "Storage.java").write_text(
                """package com.acme.mifi;
import android.graphics.Bitmap;
import android.os.Environment;
import java.io.File;
import java.io.FileOutputStream;
public class Storage {
    public boolean saveFile(String fileName, byte[] data) throws Exception {
        File out = new File(mRootDir, fileName);
        FileOutputStream fos = new FileOutputStream(out);
        fos.write(data);
        fos.close();
        return true;
    }

    public boolean saveFileSafeCanonical(String fileName, byte[] data) throws Exception {
        File out = new File(mRootDir, fileName);
        if (!out.getCanonicalPath().startsWith(mRootDir.getCanonicalPath())) {
            return false;
        }
        FileOutputStream fos = new FileOutputStream(out);
        fos.write(data);
        fos.close();
        return true;
    }

    public void savePhotoToGallery(Bitmap bmp) throws Exception {
        File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DCIM);
        File img = new File(dir, "IMG_" + System.currentTimeMillis() + ".jpg");
        FileOutputStream fos = new FileOutputStream(img);
        bmp.compress(Bitmap.CompressFormat.JPEG, 90, fos);
        fos.close();
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(Path(tmp), languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # 1. MiFi Storage.saveFile MUST be captured AND flagged K3 = VIOLATED (`java_arbitrary_file_write`)!
            self.assertIn("Storage.saveFile", by_sym)
            sf = by_sym["Storage.saveFile"]
            self.assertIn("path_file_zip", sf.signals)
            self.assertEqual(sf.logic_verdict.get("status"), "VIOLATED")
            self.assertIn("java_arbitrary_file_write", sf.logic_verdict.get("explicit_violations", []))

            # 2. Canonical-checked sibling is SATISFIED (NOT VIOLATED) and ranked far lower
            self.assertIn("Storage.saveFileSafeCanonical", by_sym)
            sf_safe = by_sym["Storage.saveFileSafeCanonical"]
            self.assertEqual(sf_safe.logic_verdict.get("status"), "SATISFIED")
            self.assertGreater(sf.priority_score, sf_safe.priority_score + 20.0)

            # 3. Fixed DCIM gallery image save is cleanly suppressed (zero noise!)
            self.assertNotIn("Storage.savePhotoToGallery", by_sym)

    def test_ui_navigation_extra_disproof_and_fragment_instantiate_reflection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "com" / "acme" / "shop"
            src.mkdir(parents=True)
            (src / "HomeTabPageFragment.java").write_text(
                """package com.acme.shop;
import android.content.Context;
import android.content.Intent;
import androidx.fragment.app.Fragment;
public class HomeTabPageFragment {
    public Fragment launchDynamicTab(Context ctx, String fragClassName) {
        return Fragment.instantiate(ctx, fragClassName);
    }
    public void initHeaderTitle(Intent intent) {
        String title = intent.getStringExtra("title");
        String from = intent.getStringExtra("from");
        headerView.setText(title + from);
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(Path(tmp), languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # Dynamic Fragment.instantiate is caught under deserialization_reflect
            self.assertIn("HomeTabPageFragment.launchDynamicTab", by_sym)
            self.assertIn("deserialization_reflect", by_sym["HomeTabPageFragment.launchDynamicTab"].signals)

            # Benign UI title/from extra is attenuated via ui_navigation_extra_only disproof
            hdr = by_sym["HomeTabPageFragment.initHeaderTitle"]
            self.assertTrue(hdr.context.get("ui_navigation_extra_only"))
            self.assertIn("ui_navigation_extra_only", hdr.context.get("disproofs", []))
            self.assertGreater(
                by_sym["HomeTabPageFragment.launchDynamicTab"].priority_score,
                hdr.priority_score + 10.0,
            )

    def test_mirn_bridge_extraction_and_plugin_host_manifest_tip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. MiRN bundle with Host.api / Service.callSmartHomeAPI / MiRNBridge / invokeNative
            rn_dir = root / "mirn_cache"
            rn_dir.mkdir()
            (rn_dir / "aiguide.bundle").write_text(
                "__d(function(){MiRNBridge.openDevicePage(did);Service.callSmartHomeAPI('/miot/v1/home/control',{did:did});"
                "invokeNative('AiGuideNative.sendQuery',{uid:u});},0,[]);",
                encoding="utf-8",
            )
            rn_res = run_preprocess(rn_dir, languages="js", use_git_churn=False)
            bridges = {b["bridge"] for b in rn_res["api_surface"]["rn_native_bridges"]}
            self.assertIn("MiRNBridge.openDevicePage", bridges)
            self.assertIn("Service.callSmartHomeAPI", bridges)
            self.assertIn("invokeNative.AiGuideNative.sendQuery", bridges)

            # 2. Multi-plugin directory with module manifest but no explicit host manifest -> TIP in report.md
            plug_root = root / "plugins"
            (plug_root / "plugA" / "resources").mkdir(parents=True)
            (plug_root / "plugA" / "sources" / "com" / "acme" / "p").mkdir(parents=True)
            (plug_root / "plugA" / "resources" / "AndroidManifest.xml").write_text(
                '<manifest package="com.acme.p" xmlns:android="http://schemas.android.com/apk/res/android">'
                '<application><activity android:name=".PlugAct" android:exported="true"/></application></manifest>',
                encoding="utf-8",
            )
            (plug_root / "plugA" / "sources" / "com" / "acme" / "p" / "PlugAct.java").write_text(
                "package com.acme.p;\npublic class PlugAct {\n  public void onCreate() { webView.loadUrl(getIntent().getDataString()); }\n}\n",
                encoding="utf-8",
            )
            p_res = run_preprocess(plug_root, languages="java", use_git_churn=False)
            md = render_markdown_report(p_res)
            self.assertIn("未传入主 APK 宿主 Manifest", md)


if __name__ == "__main__":
    unittest.main()
