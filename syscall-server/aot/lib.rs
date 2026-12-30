// SPDX-License-Identifier: MIT
//! Static compiler entry for the server's optional backend module.
#![cfg(feature = "llvmbpf-compiler")]

use llvmbpf_compiler::{compile_aot_object, Options};
use std::ffi::c_void;

use bpftime_runtime::elf;

pub fn compile(code: &[u8]) -> Option<Vec<u8>> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => 1,
        "aarch64" => 2,
        #[cfg(target_arch = "riscv64")]
        "riscv64" => llvmbpf_compiler::ARCH_RISCV64,
        _ => return None,
    };
    let bytes = compile_aot_object(code, arch, &Options::default()).ok()?;
    let obj = elf::Object::parse(&bytes)?;
    obj.relocate(|_, _, _| Some(()))?;
    Some(bytes)
}

type Bytes = *const u8;
type Publish = unsafe extern "C" fn(*mut c_void, Bytes, usize, Bytes, usize) -> i32;

fn compile_and_publish(bytes: &[u8], emit: impl FnOnce(&[u8], &[u8]) -> i32) -> i32 {
    let object = compile(bytes).unwrap_or_default();
    emit(bytes, &object)
}

#[no_mangle]
unsafe extern "C" fn bpftime_compile_prog(
    code: Bytes,
    len: usize,
    ctx: *mut c_void,
    publish: Publish,
) -> i32 {
    if code.is_null() || len == 0 || len > isize::MAX as usize {
        return -22;
    }
    let bytes = std::slice::from_raw_parts(code, len).to_vec();
    compile_and_publish(&bytes, |insns, obj| {
        publish(ctx, insns.as_ptr(), insns.len(), obj.as_ptr(), obj.len())
    })
}

#[test]
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn reject_invalid_helper_relocation() {
    let code = [0x0000_000e_0000_0085u64, 0x95];
    let mut bytes = compile(&code.map(u64::to_le_bytes).concat()).unwrap();
    let name = b"_bpf_helper_ext_0014";
    let pos = bytes.windows(name.len()).position(|s| s == name).unwrap();
    bytes[pos] = b'?';
    assert!(elf::Object::parse(&bytes)
        .unwrap()
        .relocate(|_, _, _| Some(()))
        .is_none());
}
