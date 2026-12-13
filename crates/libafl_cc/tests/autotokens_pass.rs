#![cfg(all(unix, feature = "autotokens"))]

use core::fmt::Write;
use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use libafl_cc::{
    ClangWrapper, LLVMPasses, ToolWrapper,
    clang::{CLANG_PATH, LIBAFL_CC_LLVM_VERSION},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.0) {
            eprintln!("warning: failed to remove {}: {err}", self.0.display());
        }
    }
}

fn dict_token(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in bytes {
        if b.is_ascii_graphic() && b != b'\\' && b != b'"' {
            out.push(b as char);
        } else {
            write!(&mut out, "\\x{b:02x}").unwrap();
        }
    }
    out.push('"');
    out
}

#[test]
#[cfg_attr(miri, ignore)]
fn autotokens_dict2file_and_section_output() {
    if LIBAFL_CC_LLVM_VERSION.is_none() || !LLVMPasses::AutoTokens.path().exists() {
        return;
    }
    let dir = TempDir::new("libafl_autotokens");
    let src_path = dir.0.join("sample.c");
    let obj_path = dir.0.join("sample.o");
    let dict_path = dir.0.join("sample.dict");
    fs::write(
        &src_path,
        r#"
#include <stddef.h>
#include <stdint.h>
extern int strcmp(const char *, const char *);
extern int OPENSSL_strcasecmp(const char *, const char *);
extern int sqlite3_stricmp(const char *, const char *);
extern char *strstr(const char *, const char *);
extern void *memmem(const void *, size_t, const void *, size_t);
extern char *g_strstr_len(const char *, long, const char *);
extern int CRYPTO_memcmp(const void *, const void *, size_t);
static const char OFFSET_SRC[] = "SKIP_ME_TAIL_TOK";

int check(const char *s, const void *buf, size_t n, int32_t x, uint32_t u, int64_t wide) {
    char local_tok[] = "TOK_LOCAL_BUF";
    return (0x22220000u < u) + (x > (int32_t)0x90000000u) + (wide > 0x90000000LL) +
           (u == 0x10000u) + (strcmp(s, "ab") == 0) + (strcmp("LEFT_CONST_TOK", s) == 0) +
           (OPENSSL_strcasecmp(s, "TOK_OPENSSL") == 0) + (sqlite3_stricmp(s, "TOK_SQLITE") == 0) +
           (strstr(s, "TOK_NEEDLE") != 0) + (memmem(buf, n, "TOK_MEMMEM", 10) != 0) +
           (g_strstr_len(s, (long)n, "TOK_GSTRSTR") != 0) +
           (CRYPTO_memcmp(buf, "AB\0CDEF", 7) == 0) + (strcmp(s, OFFSET_SRC + 8) == 0) +
           (strcmp(s, local_tok) == 0) + (strstr("DO_NOT_EMIT_HAYSTACK", s) != 0);
}
"#,
    )
    .unwrap();

    let mut wrapper = ClangWrapper::new();
    wrapper
        .silence(true)
        .dont_optimize()
        .add_pass(LLVMPasses::AutoTokens)
        .parse_args(&[
            "libafl_cc",
            "-c",
            src_path.to_str().unwrap(),
            "-o",
            obj_path.to_str().unwrap(),
        ])
        .unwrap();
    let args = wrapper.command().unwrap();
    let status = Command::new(&args[0])
        .args(&args[1..])
        .env("AFL_LLVM_DICT2FILE", &dict_path)
        .env_remove("AFL_LLVM_DICT2FILE_NO_MAIN")
        .status()
        .unwrap();
    assert!(status.success());

    let dict = fs::read_to_string(&dict_path).unwrap();
    let ints = [
        dict_token(&0x2222_0000_u32.to_ne_bytes()),
        dict_token(&0x2222_0001_u32.to_ne_bytes()),
        dict_token(&0x9000_0000_u32.to_ne_bytes()),
        dict_token(&0x9000_0001_u32.to_ne_bytes()),
        dict_token(&0x0000_0000_9000_0000_u64.to_ne_bytes()),
        dict_token(&0x0000_0000_9000_0001_u64.to_ne_bytes()),
        dict_token(&0x0001_0000_u32.to_ne_bytes()),
    ];
    for tok in ints.iter().map(String::as_str).chain([
        "\"ab\"",
        "\"LEFT_CONST_TOK\"",
        "\"TOK_OPENSSL\"",
        "\"TOK_SQLITE\"",
        "\"TOK_NEEDLE\"",
        "\"TOK_MEMMEM\"",
        "\"TOK_GSTRSTR\"",
        "\"AB\\x00CDEF\"",
        "\"TAIL_TOK\"",
        "\"TOK_LOCAL_BUF\"",
    ]) {
        assert!(dict.contains(tok), "missing {tok} in:\n{dict}");
    }
    assert!(!dict.contains("DO_NOT_EMIT_HAYSTACK") && !dict.contains("SKIP_ME"));

    // Section mode (AFL_LLVM_DICT2FILE unset): verify private retained global in libafl_token.
    let ir_path = dir.0.join("sample.ll");
    let pass = LLVMPasses::AutoTokens.path();
    let status = Command::new(CLANG_PATH)
        .args([
            "-O0",
            "-S",
            "-emit-llvm",
            "-Xclang",
            &format!("-fpass-plugin={}", pass.display()),
            src_path.to_str().unwrap(),
            "-o",
            ir_path.to_str().unwrap(),
        ])
        .env_remove("AFL_LLVM_DICT2FILE")
        .status()
        .unwrap();
    assert!(status.success());
    let ir = fs::read_to_string(&ir_path).unwrap();
    let dict_line = ir
        .lines()
        .find(|l| l.contains("libafl_dictionary_") && l.contains("= private constant"))
        .expect("missing libafl_dictionary_ global");
    assert!(
        dict_line.contains("libafl_token")
            && dict_line.contains("align 1")
            && dict_line.contains("\\0FLEFT_CONST_TOK\\00")
            && ir.contains("@llvm.compiler.used")
    );
}
