#![cfg(all(unix, feature = "cmplog-instructions", feature = "cmplog-routines"))]

mod common;

use std::{fs, process::Command};

use common::TempDir;
use libafl_cc::{
    LLVMPasses,
    clang::{CLANG_PATH, LIBAFL_CC_LLVM_VERSION},
};

fn emit_ir(
    dir: &TempDir,
    name: &str,
    src: &str,
    opt: &str,
    passes: &[LLVMPasses],
    mllvm: &[&str],
    extra: &[&str],
) -> String {
    let src_path = dir.0.join(format!("{name}.c"));
    let ir_path = dir.0.join(format!("{name}.ll"));
    fs::write(&src_path, src).unwrap();

    let mut cmd = Command::new(CLANG_PATH);
    cmd.args([opt, "-S", "-emit-llvm", "-fno-builtin"])
        .args(extra);
    for pass in passes {
        let p = pass.path();
        cmd.args(["-Xclang", "-load", "-Xclang", p.to_str().unwrap()]);
        cmd.args(["-Xclang", &format!("-fpass-plugin={}", p.display())]);
    }
    for arg in mllvm {
        cmd.args(["-mllvm", arg]);
    }
    let out = cmd
        .args([src_path.to_str().unwrap(), "-o", ir_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read_to_string(&ir_path).unwrap()
}

fn ready() -> bool {
    LIBAFL_CC_LLVM_VERSION.is_some()
        && LLVMPasses::CmpLogInstructions.path().exists()
        && LLVMPasses::CmpLogRtn.path().exists()
}

#[test]
#[cfg_attr(miri, ignore)]
fn cmplog_routines_substrings_and_stdstring_overloads() {
    if !ready() {
        return;
    }
    let dir = TempDir::new("libafl_cmplog_rtn");

    // Regression: module containing ONLY strcmp + strncmp previously exited early.
    let only_str = "
#include <stddef.h>
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);
int f(const char *a, const char *b) { return strcmp(a, b) + strncmp(a, b, 5); }
";
    let ir = emit_ir(
        &dir,
        "only_str",
        only_str,
        "-O0",
        &[LLVMPasses::CmpLogRtn],
        &[],
        &[],
    );
    assert!(ir.contains("call void @__cmplog_rtn_hook_str("));
    assert!(ir.contains("call void @__cmplog_rtn_hook_strn("));

    let src = "
#include <stddef.h>
extern char *strstr(const char *, const char *);
extern char *g_strstr_len(const char *, long, const char *);
extern void *memmem(const void *, size_t, const void *, size_t);
extern char *strnstr(const char *, const char *, size_t);
extern int sqlite3_stricmp(const char *, const char *);
extern int cxx_ss(const void *, const void *)
    asm(\"_ZNSt3__1eqB8ne180100IcNS_11char_traitsIcEENS_9allocatorIcEEEEbRKNS_12basic_stringIT_T0_T1_EESA_\");
extern int cxx_sc(const void *, const char *)
    asm(\"_ZNSt3__1eqB8ne180100IcNS_11char_traitsIcEENS_9allocatorIcEEEEbRKNS_12basic_stringIT_T0_T1_EEPKS6_\");
extern int gcc_ss(const void *, const void *)
    asm(\"_ZSteqIcSt11char_traitsIcESaIcEEbRKNSt7__cxx1112basic_stringIT_T0_T1_EESA_\");
extern int gcc_sc(const void *, const char *)
    asm(\"_ZSteqIcSt11char_traitsIcESaIcEEbRKNSt7__cxx1112basic_stringIT_T0_T1_EEPKS5_\");
extern int gcc_cs(const char *, const void *)
    asm(\"_ZSteqIcSt11char_traitsIcESaIcEEbPKT_RKNSt7__cxx1112basic_stringIS3_T0_T1_EE\");
int g(const char *a, const char *b, const void *s1, const void *s2, size_t n) {
    return (strstr(a, b) != 0) + (g_strstr_len(a, (long)n, b) != 0) +
           (memmem(a, n, b, 4) != 0) + (strnstr(a, b, n) != 0) +
           (sqlite3_stricmp(a, b) == 0) + cxx_ss(s1, s2) + cxx_sc(s1, a) +
           gcc_ss(s1, s2) + gcc_sc(s1, a) + gcc_cs(a, s1);
}
";
    // Verify both native and Mach-O (which prefixes asm() symbols with '\x01').
    for (tag, extra) in [
        ("host", &[][..]),
        ("macho", &["--target=arm64-apple-macosx14.0"][..]),
    ] {
        let ir = emit_ir(
            &dir,
            tag,
            src,
            "-O0",
            &[LLVMPasses::CmpLogRtn],
            &["-cmplog_routines_extended=1"],
            extra,
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_hook_str_extended(")
                .count(),
            2
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_hook_strn_extended(")
                .count(),
            2
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_hook_n_extended(")
                .count(),
            1
        );
        assert!(ir.contains("llvm.umin.i64"));
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_llvm_stdstring_stdstring_extended(")
                .count(),
            1
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_llvm_stdstring_cstring_extended(")
                .count(),
            1
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_gcc_stdstring_stdstring_extended(")
                .count(),
            1
        );
        assert_eq!(
            ir.matches("call void @__cmplog_rtn_gcc_stdstring_cstring_extended(")
                .count(),
            2
        );
        assert!(!ir.contains("call void @__cmplog_rtn_hook_extended("));
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn cmplog_instructions_loops_sancov_and_ignore_filter() {
    if !ready() {
        return;
    }
    let dir = TempDir::new("libafl_cmplog_ins");

    let src = "
#include <stdint.h>
extern uint32_t rd(void);
int scan_for(const uint32_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) if (p[i] == 0xdeadbeefu) return (int)i;
    return -1;
}
void wait_while(void) { while (rd() != 0xcafebabeu) {} }
void wait_do(void) { uint32_t v; do { v = rd(); } while (v != 0x41424344u); }
int scan_inf(const uint32_t *p) {
    for (;;) { uint32_t t = *p++; if (t == 0x13371337u) return 1; if (!t) return 0; }
}
int fixed_loop(const uint32_t *a) {
    int s = 0; for (uint32_t i = 0; i < 64u; ++i) s += (int)a[i]; return s;
}
int dyn_start_loop(const uint32_t *a, uint32_t start) {
    int s = 0; for (uint32_t i = start; i < 64u; ++i) s += (int)a[i]; return s;
}
int _GLOBAL__sub_I_ctor(uint32_t x) { return x == 0x11112222u; }
int _ZN12_GLOBAL__N_16helperEj(uint32_t x) { return x == 0x33334444u; }
";
    for opt in ["-O0", "-O2"] {
        let ir = emit_ir(
            &dir,
            &format!("loops_{}", &opt[1..]),
            src,
            opt,
            &[LLVMPasses::CmpLogInstructions],
            &[],
            &["-fno-vectorize", "-fno-unroll-loops"],
        );
        for dec in [
            "-559038737",
            "-889275714",
            "1094861636",
            "322376503",
            "858997828",
        ] {
            assert!(
                ir.lines()
                    .any(|l| l.contains("@__cmplog_ins_hook4(") && l.contains(dec)),
                "missing hook for {dec} at {opt}"
            );
        }
        assert!(
            !ir.lines()
                .any(|l| l.contains("@__cmplog_ins_hook4(") && l.contains("286335522"))
        );
        if opt == "-O2" {
            let fixed = ir
                .split("define ")
                .find(|c| c.contains("@fixed_loop("))
                .and_then(|c| c.split("\n}\n").next())
                .unwrap();
            assert!(!fixed.contains("@__cmplog_ins_hook"));
            let dyn_start = ir
                .split("define ")
                .find(|c| c.contains("@dyn_start_loop("))
                .and_then(|c| c.split("\n}\n").next())
                .unwrap();
            assert!(dyn_start.contains("@__cmplog_ins_hook"));
        }
    }

    // SanitizerCoverage guard count must stay unchanged.
    let cmp = "
#include <stdint.h>
int f(uint32_t x, uint32_t y) { return x == 0xdeadbeefu ? 1 : (y > 0x12345678u ? 2 : 0); }
";
    let plain = emit_ir(
        &dir,
        "sc0",
        cmp,
        "-O2",
        &[],
        &[],
        &["-fsanitize-coverage=trace-pc-guard"],
    );
    let hooked = emit_ir(
        &dir,
        "sc1",
        cmp,
        "-O2",
        &[LLVMPasses::CmpLogInstructions],
        &["-cmplog_instructions_extended=1"],
        &["-fsanitize-coverage=trace-pc-guard"],
    );
    assert_eq!(
        plain.matches("@__sanitizer_cov_trace_pc_guard(").count(),
        hooked.matches("@__sanitizer_cov_trace_pc_guard(").count()
    );
}

#[cfg(target_pointer_width = "64")]
#[test]
#[cfg_attr(miri, ignore)]
fn cmplog_non_pow2_128bit_switch_and_windows_target() {
    if !ready() {
        return;
    }
    let dir = TempDir::new("libafl_cmplog_128");
    let src = "
int cmp24(signed _BitInt(24) a, signed _BitInt(24) b) { return a < b; }
int sw128(unsigned __int128 v) {
    switch (v) { case 0x1111111122222222ULL: return 1; case 0x3333333344444444ULL: return 2; default: return 0; }
}
";
    let ext = emit_ir(
        &dir,
        "ext",
        src,
        "-O0",
        &[LLVMPasses::CmpLogInstructions],
        &["-cmplog_instructions_extended=1"],
        &[],
    );
    assert!(
        ext.contains("sext i24")
            && ext.contains("call void @__cmplog_ins_hookN_extended(i128")
            && ext.contains("i8 4, i8 3)")
    );
    assert_eq!(
        ext.matches("call void @__cmplog_ins_hook16_extended(")
            .count(),
        2
    );

    let std_ir = emit_ir(
        &dir,
        "std",
        src,
        "-O0",
        &[LLVMPasses::CmpLogInstructions],
        &[],
        &[],
    );
    assert!(std_ir.contains("call void @__cmplog_ins_hook4("));
    assert_eq!(std_ir.matches("call void @__cmplog_ins_hook16(").count(), 2);

    let win = emit_ir(
        &dir,
        "win",
        src,
        "-O0",
        &[LLVMPasses::CmpLogInstructions],
        &["-cmplog_instructions_extended=1"],
        &["--target=x86_64-pc-windows-msvc"],
    );
    assert!(!win.contains("__cmplog_ins_hook16") && !win.contains("__cmplog_ins_hookN"));

    let x32 = emit_ir(
        &dir,
        "x32",
        src,
        "-O0",
        &[LLVMPasses::CmpLogInstructions],
        &["-cmplog_instructions_extended=1"],
        &["--target=x86_64-unknown-linux-gnux32"],
    );
    assert!(!x32.contains("__cmplog_ins_hook16") && !x32.contains("__cmplog_ins_hookN"));

    if LLVMPasses::AutoTokens.path().exists() {
        let order_src = "
extern int strcmp(const char *, const char *);
int check_tok(const char *s) { return strcmp(s, \"MAGIC_TOKEN_XYZ\") == 0; }
";
        let ordered = emit_ir(
            &dir,
            "cmplog_then_autotokens",
            order_src,
            "-O2",
            &[
                LLVMPasses::CmpLogInstructions,
                LLVMPasses::CmpLogRtn,
                LLVMPasses::AutoTokens,
            ],
            &[],
            &[],
        );
        assert!(ordered.contains("libafl_dictionary_") && ordered.contains("MAGIC_TOKEN_XYZ"));
    }
}
