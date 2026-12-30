use elysian_cuda_vk::cuInit;

/// Dedicated integration binary so lazy Vulkan init runs in a fresh process.
/// Run with `VK_ICD_FILENAMES=.../lvp_icd.x86_64.json ELYSIAN_CUDA_VK_BACKEND=hardware-only`.
#[test]
#[ignore = "requires CPU-only ICD + ELYSIAN_CUDA_VK_BACKEND=hardware-only or vendor mismatch"]
fn fail_closed_rejects_disallowed_icd() {
    let rc = cuInit(0);
    assert_ne!(
        rc, 0,
        "expected cuInit to fail closed when BackendMode rejects the available Vulkan ICD"
    );
}
