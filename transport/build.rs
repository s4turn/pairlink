use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

const ARCHIVE: &str = "vendor/mbedtls-3.6.8.tar.bz2";
const SHA256: &str = "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b";

fn main() {
    println!("cargo:rerun-if-changed={ARCHIVE}");
    println!("cargo:rerun-if-changed=vendor/pairlink_config.h");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let src = out.join("mbedtls-3.6.8");
    let archive = fs::read(ARCHIVE).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&archive)),
        SHA256,
        "Mbed TLS source checksum"
    );
    let mut release = tar::Archive::new(bzip2::read::BzDecoder::new(&archive[..]));
    for entry in release.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap();
        if path.starts_with("mbedtls-3.6.8/include") || path.starts_with("mbedtls-3.6.8/library") {
            entry.unpack_in(&out).unwrap();
        }
    }
    let include = src.join("include");
    let lib = src.join("library");
    let config = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("vendor");
    let mut cc = cc::Build::new();
    cc.include(&include)
        .include(&config)
        .include(&lib)
        .define("MBEDTLS_CONFIG_FILE", "\"pairlink_config.h\"")
        .warnings(false);
    let mut sources = fs::read_dir(&lib)
        .unwrap()
        .map(|x| x.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "c"))
        .collect::<Vec<_>>();
    sources.sort();
    cc.files(sources).compile("pairlink_mbedtls");

    // Generate C layouts using the same target configuration as the C objects.
    let tool = cc.get_compiler();
    let mut bindings = bindgen::Builder::default()
        .header_contents(
            "wrapper.h",
            "#include <mbedtls/ssl.h>\n#include <psa/crypto.h>",
        )
        .clang_arg(format!("-I{}", include.display()))
        .clang_arg(format!("-I{}", config.display()))
        .clang_arg("-DMBEDTLS_CONFIG_FILE=\"pairlink_config.h\"")
        .allowlist_function("mbedtls_ssl_.*|psa_crypto_init")
        .allowlist_var("MBEDTLS_SSL_.*|MBEDTLS_ERR_SSL_.*|MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256")
        .derive_default(true)
        .layout_tests(false)
        .generate_comments(false);
    let args: Vec<_> = tool
        .args()
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect();
    for (i, arg) in args.iter().enumerate() {
        if arg.as_ref() == "-isysroot" {
            bindings = bindings.clang_args([arg.as_ref(), args[i + 1].as_ref()]);
        } else if arg.starts_with("--sysroot=") {
            bindings = bindings.clang_arg(arg.as_ref());
        }
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // NDK clang launchers implicitly select this header sysroot.
        if let Some(bin) = tool
            .path()
            .canonicalize()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
        {
            let sysroot = bin.join("../sysroot");
            if sysroot.is_dir() {
                bindings = bindings.clang_arg(format!("--sysroot={}", sysroot.display()));
            }
        }
    }
    bindings
        .generate()
        .expect("Mbed TLS bindings")
        .write_to_file(out.join("bindings.rs"))
        .unwrap();
}
