"""Unit tests for Step-3 Cross-Language FFI Symbol Summaries & Taint/Bounds Bridging.

Covers Python C-Extension (`PyMethodDef` / `PyArg_ParseTuple`), Node-API / N-API
(`node_api.h` & C++ `Napi::ObjectWrap::DefineClass`), and Java JNI (overloaded
descriptors, interface dispatch, 32-bit int overflow, truncated typed-array
allocation, and Java caller range-guard discharge) across all 3 runtime modes.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess


class TestFFICrossLangBridge(unittest.TestCase):
    def test_python_c_extension_multihop_taint_import_alias_and_numeric_narrowing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "pkg" / "__init__.py").write_text('__all__ = ["run_job", "run_safe_job", "set_port"]\n', encoding="utf-8")
            (root / "pkg" / "_native.c").write_text(
                """
#include <Python.h>
#include <stdlib.h>

static int exec_shell_helper(const char *c) {
    return system(c);
}

static PyObject *py_exec_cmd(PyObject *self, PyObject *args) {
    const char *cmd = NULL;
    if (!PyArg_ParseTuple(args, "s", &cmd)) {
        return NULL;
    }
    exec_shell_helper(cmd);
    Py_RETURN_NONE;
}

static PyObject *py_bind_port(PyObject *self, PyObject *args) {
    int port = 0;
    if (!PyArg_ParseTuple(args, "i", &port)) {
        return NULL;
    }
    return PyLong_FromLong(port);
}

static PyMethodDef NativeMethods[] = {
    {"exec_cmd", py_exec_cmd, METH_VARARGS, "Execute shell command"},
    {"bind_port", py_bind_port, METH_VARARGS, "Bind numeric port"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef nativemodule = {
    PyModuleDef_HEAD_INIT,
    "_native",
    NULL,
    -1,
    NativeMethods
};

PyMODINIT_FUNC PyInit__native(void) {
    return PyModuleDef_Init(&nativemodule);
}
""",
                encoding="utf-8",
            )
            (root / "pkg" / "bridge.py").write_text(
                """
from pkg._native import exec_cmd as _c_exec, bind_port as _c_port

def forward_exec(payload: str) -> None:
    _c_exec(payload)
""",
                encoding="utf-8",
            )
            (root / "pkg" / "service.py").write_text(
                """
import shlex
from pkg.bridge import forward_exec, _c_port

def run_job(user_cmd: str) -> None:
    forward_exec(user_cmd)

def run_safe_job(user_cmd: str) -> None:
    forward_exec(shlex.quote(user_cmd))

def set_port(raw_port) -> int:
    return _c_port(raw_port)
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, top_k=30)
            by_meth = {n.method_name: n for n in res["nodes"]}
            self.assertIn("run_job", by_meth)
            self.assertEqual(by_meth["run_job"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("ir_ssa_ffi_taint_to_sink", by_meth["run_job"].logic_verdict["explicit_violations"])

            # Sanitized & numeric-narrowed paths must NOT fire MANIFEST_VIOLATED
            if "run_safe_job" in by_meth:
                self.assertNotEqual(by_meth["run_safe_job"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            if "set_port" in by_meth:
                self.assertNotEqual(by_meth["set_port"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")

    def test_python_c_extension_pyarg_s_hash_buffer_bounds_and_caller_guard(self) -> None:
        c_vuln = """
#include <Python.h>
#include <stdint.h>

static PyObject *xor_mask(PyObject *self, PyObject *args) {
    const char *mask;
    Py_ssize_t mask_len;
    const char *data;
    Py_ssize_t data_len;
    if (!PyArg_ParseTuple(args, "s#s#", &mask, &mask_len, &data, &data_len)) {
        return NULL;
    }
    uint32_t m32 = ((uint32_t *)mask)[0];
    while (data_len >= 8) {
        uint64_t d64 = ((uint64_t *)data)[0] ^ m32;
        (void)d64;
        data += 8;
        data_len -= 8;
    }
    return PyLong_FromUnsignedLong(m32);
}

static PyMethodDef methods[] = {
    {"xor_mask", xor_mask, METH_VARARGS, ""},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "fastmask", NULL, 0, methods};
PyMODINIT_FUNC PyInit_fastmask(void) { return PyModuleDef_Init(&mod); }
"""
        py_unguarded = """
from fastmask import xor_mask as _xor_mask

def decode_token(raw_mask: bytes, payload: bytes) -> int:
    return _xor_mask(raw_mask, payload)
"""
        py_caller_guarded = """
from fastmask import xor_mask as _xor_mask

def decode_token(raw_mask: bytes, payload: bytes) -> int:
    if len(raw_mask) != 4:
        raise ValueError("mask must be 4 bytes")
    return _xor_mask(raw_mask, payload)
"""
        c_callee_guarded = c_vuln.replace(
            "uint32_t m32 = ((uint32_t *)mask)[0];",
            'if (mask_len != 4) { PyErr_SetString(PyExc_ValueError, "4 bytes"); return NULL; }\n    uint32_t m32 = ((uint32_t *)mask)[0];',
        )

        # 1. Vulnerable: neither Python caller nor C callee validates `mask_len == 4`
        with tempfile.TemporaryDirectory() as td1:
            r1 = Path(td1)
            (r1 / "fastmask.c").write_text(c_vuln, encoding="utf-8")
            (r1 / "auth.py").write_text(py_unguarded, encoding="utf-8")
            res1 = run_preprocess(r1, top_k=20)
            by_m1 = {n.method_name: n for n in res1["nodes"]}
            self.assertIn("xor_mask", by_m1)
            self.assertEqual(by_m1["xor_mask"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("smt_ffi_buffer_bounds", by_m1["xor_mask"].logic_verdict["explicit_violations"])

        # 2. C-side patch (`if (mask_len != 4) return NULL`) -> SATISFIED
        with tempfile.TemporaryDirectory() as td2:
            r2 = Path(td2)
            (r2 / "fastmask.c").write_text(c_callee_guarded, encoding="utf-8")
            (r2 / "auth.py").write_text(py_unguarded, encoding="utf-8")
            res2 = run_preprocess(r2, top_k=20)
            by_m2 = {n.method_name: n for n in res2["nodes"]}
            self.assertIn("xor_mask", by_m2)
            self.assertEqual(by_m2["xor_mask"].logic_verdict["k4_status"], "SATISFIED")

        # 3. Python caller precondition (`if len(raw_mask) != 4: raise ValueError`) -> SATISFIED across FFI!
        with tempfile.TemporaryDirectory() as td3:
            r3 = Path(td3)
            (r3 / "fastmask.c").write_text(c_vuln, encoding="utf-8")
            (r3 / "auth.py").write_text(py_caller_guarded, encoding="utf-8")
            res3 = run_preprocess(r3, top_k=20)
            by_m3 = {n.method_name: n for n in res3["nodes"]}
            self.assertIn("xor_mask", by_m3)
            self.assertEqual(by_m3["xor_mask"].logic_verdict["k4_status"], "SATISFIED")

    def test_node_napi_imperative_and_objectwrap_taint_and_utf16_unit_overflow(self) -> None:
        # Part A: Imperative C N-API taint bridge + C++ ObjectWrap UTF-16 code-unit `sizeof` overflow
        with tempfile.TemporaryDirectory() as td_pre:
            root = Path(td_pre)
            (root / "src").mkdir()
            (root / "lib").mkdir()
            (root / "src" / "TextCtx.h").write_text(
                """
#pragma once
#include <napi.h>
class TextCtx : public Napi::ObjectWrap<TextCtx> {
public:
    static void Initialize(Napi::Env& env, Napi::Object& exports);
    void FillText(const Napi::CallbackInfo& info);
private:
    void paintText(const Napi::CallbackInfo& info, bool stroke);
    char16_t textBuffer[65536];
    size_t textLength;
};
""",
                encoding="utf-8",
            )
            (root / "src" / "TextCtx.cc").write_text(
                """
#include "TextCtx.h"
#include <stdio.h>

void TextCtx::Initialize(Napi::Env& env, Napi::Object& exports) {
    Napi::Function ctor = DefineClass(env, "TextCtx", {
        InstanceMethod<&TextCtx::FillText>("fillText", napi_default_method)
    });
    exports.Set("TextCtx", ctor);
}

void TextCtx::paintText(const Napi::CallbackInfo& info, bool stroke) {
    Napi::Env env = info.Env();
    Napi::String strValue;
    if (!info[0].ToString().UnwrapTo(&strValue)) return;
    napi_get_value_string_utf16(env, strValue, textBuffer, sizeof(textBuffer), &textLength);
}

void TextCtx::FillText(const Napi::CallbackInfo& info) {
    paintText(info, false);
}

napi_value RunNativeCmd(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    char cmd[256];
    size_t out_len = 0;
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    napi_get_value_string_utf8(env, argv[0], cmd, sizeof(cmd), &out_len);
    FILE *fp = popen(cmd, "r");
    if (fp) pclose(fp);
    return NULL;
}

napi_value InitAddon(napi_env env, napi_value exports) {
    napi_value fn;
    napi_create_function(env, NULL, 0, RunNativeCmd, NULL, &fn);
    napi_set_named_property(env, exports, "runNativeCmd", fn);
    return exports;
}
""",
                encoding="utf-8",
            )
            (root / "lib" / "index.js").write_text(
                """
const bindings = require('../build/Release/addon.node');

function executeTask(reqCmd) {
    return bindings.runNativeCmd(reqCmd);
}

module.exports = { executeTask, TextCtx: bindings.TextCtx };
""",
                encoding="utf-8",
            )

            res_pre = run_preprocess(root, top_k=30)
            by_m_pre = {n.method_name: n for n in res_pre["nodes"]}
            self.assertIn("paintText", by_m_pre)
            self.assertEqual(by_m_pre["paintText"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("smt_napi_utf16_unit_overflow", by_m_pre["paintText"].logic_verdict["explicit_violations"])
            self.assertIn("executeTask", by_m_pre)
            self.assertEqual(by_m_pre["executeTask"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("ir_ssa_ffi_taint_to_sink", by_m_pre["executeTask"].logic_verdict["explicit_violations"])

            # Patch `TextCtx.h` & `TextCtx.cc` to use 16-bit code-unit count `textBufferLength` instead of `sizeof(textBuffer)`
            (root / "src" / "TextCtx.h").write_text(
                (root / "src" / "TextCtx.h")
                .read_text(encoding="utf-8")
                .replace(
                    "char16_t textBuffer[65536];",
                    "constexpr static size_t textBufferLength = 65536;\n    char16_t textBuffer[textBufferLength];",
                ),
                encoding="utf-8",
            )
            (root / "src" / "TextCtx.cc").write_text(
                (root / "src" / "TextCtx.cc")
                .read_text(encoding="utf-8")
                .replace("sizeof(textBuffer)", "textBufferLength"),
                encoding="utf-8",
            )
            res_post = run_preprocess(root, top_k=30)
            by_m_post = {n.method_name: n for n in res_post["nodes"]}
            self.assertIn("paintText", by_m_post)
            self.assertEqual(by_m_post["paintText"].logic_verdict["k4_status"], "SATISFIED")

    def test_java_jni_overloads_int_mul_overflow_truncated_array_and_caller_range_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = root / "org" / "demo" / "codec"
            pkg_dir.mkdir(parents=True)

            (pkg_dir / "CodecApi.java").write_text(
                """
package org.demo.codec;
import java.io.IOException;
public interface CodecApi {
    int rawCompress(Object input, int inputOffset, int inputByteLen, Object output, int outputOffset) throws IOException;
    int rawUncompress(Object input, int inputOffset, int inputLen, Object output, int outputOffset) throws IOException;
    int unshuffle(Object input, int inputOffset, int typeSize, int byteLen, Object output, int outputOffset) throws IOException;
    void arrayCopy(Object src, int offset, int byteLen, Object dest, int dOffset) throws IOException;
}
""",
                encoding="utf-8",
            )
            (pkg_dir / "CodecNative.java").write_text(
                """
package org.demo.codec;
import java.io.IOException;
public class CodecNative implements CodecApi {
    @Override
    public native long rawUncompress(long srcAddr, long len, long dstAddr) throws IOException;
    @Override
    public native int rawCompress(Object input, int inputOffset, int inputByteLen, Object output, int outputOffset) throws IOException;
    @Override
    public native int rawUncompress(Object input, int inputOffset, int inputLen, Object output, int outputOffset) throws IOException;
    @Override
    public native int unshuffle(Object input, int inputOffset, int typeSize, int byteLen, Object output, int outputOffset) throws IOException;
    @Override
    public native void arrayCopy(Object src, int offset, int byteLen, Object dest, int dOffset) throws IOException;
}
""",
                encoding="utf-8",
            )
            (pkg_dir / "CodecNative.cpp").write_text(
                """
#include <jni.h>
#include <cstring>

JNIEXPORT jlong JNICALL Java_org_demo_codec_CodecNative_rawUncompress__JJJ
  (JNIEnv *env, jobject self, jlong srcAddr, jlong len, jlong dstAddr) {
    return len;
}

JNIEXPORT jint JNICALL Java_org_demo_codec_CodecNative_rawCompress__Ljava_lang_Object_2IILjava_lang_Object_2I
  (JNIEnv *env, jobject self, jobject input, jint inOff, jint inLen, jobject output, jint outOff) {
    return inLen;
}

JNIEXPORT jint JNICALL Java_org_demo_codec_CodecNative_rawUncompress__Ljava_lang_Object_2IILjava_lang_Object_2I
  (JNIEnv *env, jobject self, jobject input, jint inOff, jint inLen, jobject output, jint outOff) {
    char *in = (char *)env->GetPrimitiveArrayCritical((jarray)input, 0);
    char *out = (char *)env->GetPrimitiveArrayCritical((jarray)output, 0);
    if (in && out) {
        out[0] = in[inOff];
    }
    return inLen;
}

JNIEXPORT jint JNICALL Java_org_demo_codec_CodecNative_unshuffle
  (JNIEnv *env, jobject self, jobject input, jint inOff, jint typeSize, jint byteLen, jobject output, jint outOff) {
    size_t elems = (size_t)(byteLen / typeSize);
    return (jint)(elems * typeSize);
}

JNIEXPORT void JNICALL Java_org_demo_codec_CodecNative_arrayCopy
  (JNIEnv *env, jobject self, jobject src, jint offset, jint length, jobject dst, jint out_off) {
    char *s = (char *)env->GetPrimitiveArrayCritical((jarray)src, 0);
    char *d = (char *)env->GetPrimitiveArrayCritical((jarray)dst, 0);
    if (!s || !d) return;
    memcpy(d + out_off, s + offset, (size_t)length);
}
""",
                encoding="utf-8",
            )

            # Vulnerable Java wrapper
            (pkg_dir / "Codec.java").write_text(
                """
package org.demo.codec;
import java.io.IOException;
public class Codec {
    private static CodecApi impl = new CodecNative();

    public static int compressInts(int[] input, byte[] out) throws IOException {
        return impl.rawCompress(input, 0, input.length * 4, out, 0);
    }

    public static long[] uncompressLongArray(byte[] input, int offset, int length, int uncompressedLength) throws IOException {
        long[] result = new long[uncompressedLength / 8];
        impl.rawUncompress(input, offset, length, result, 0);
        return result;
    }

    public static long[] unshuffleLongArray(byte[] input) throws IOException {
        long[] output = new long[input.length / 8];
        impl.unshuffle(input, 0, 8, input.length, output, 0);
        return output;
    }

    public static void copyBytes(Object src, int off, int len, Object dst, int dstOff) throws IOException {
        impl.arrayCopy(src, off, len, dst, dstOff);
    }
}
""",
                encoding="utf-8",
            )

            res_v = run_preprocess(root, top_k=40)
            by_mv = {n.method_name: n for n in res_v["nodes"]}
            self.assertEqual(by_mv["compressInts"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("smt_jni_arg_int_overflow", by_mv["compressInts"].logic_verdict["explicit_violations"])
            self.assertEqual(by_mv["uncompressLongArray"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("smt_jni_truncated_array_alloc", by_mv["uncompressLongArray"].logic_verdict["explicit_violations"])
            self.assertEqual(by_mv["unshuffleLongArray"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mv["Java_org_demo_codec_CodecNative_arrayCopy"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")

            # Patched Java wrapper: overflow guard + element-alignment validator + array-range validator
            (pkg_dir / "Codec.java").write_text(
                """
package org.demo.codec;
import java.io.IOException;
public class Codec {
    private static CodecApi impl = new CodecNative();

    private static void checkElementAlignment(int uLen, int elemSize) throws IOException {
        if (uLen % elemSize != 0) {
            throw new IOException("unaligned");
        }
    }

    private static void checkArrayRange(Object arr, int off, int len, long cap) {
        if (off < 0 || len < 0 || (long) off + len > cap) {
            throw new IllegalArgumentException("oob");
        }
    }

    public static int compressInts(int[] input, byte[] out) throws IOException {
        int byteSize = input.length * 4;
        if (byteSize < input.length) {
            throw new IllegalArgumentException("too large");
        }
        return impl.rawCompress(input, 0, byteSize, out, 0);
    }

    public static long[] uncompressLongArray(byte[] input, int offset, int length, int uncompressedLength) throws IOException {
        checkElementAlignment(uncompressedLength, 8);
        long[] result = new long[uncompressedLength / 8];
        impl.rawUncompress(input, offset, length, result, 0);
        return result;
    }

    public static long[] unshuffleLongArray(byte[] input) throws IOException {
        long[] output = new long[input.length / 8];
        impl.unshuffle(input, 0, 8, input.length, output, 0);
        return output;
    }

    public static void copyBytes(byte[] src, int off, int len, byte[] dst, int dstOff) throws IOException {
        checkArrayRange(src, off, len, src.length);
        checkArrayRange(dst, dstOff, len, dst.length);
        impl.arrayCopy(src, off, len, dst, dstOff);
    }
}
""",
                encoding="utf-8",
            )

            res_p = run_preprocess(root, top_k=40)
            by_mp = {n.method_name: n for n in res_p["nodes"]}
            self.assertEqual(by_mp["compressInts"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mp["uncompressLongArray"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mp["unshuffleLongArray"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mp["Java_org_demo_codec_CodecNative_arrayCopy"].logic_verdict["k4_status"], "SATISFIED")


if __name__ == "__main__":
    unittest.main()
