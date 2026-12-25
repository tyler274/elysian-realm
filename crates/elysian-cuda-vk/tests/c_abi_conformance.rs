//! End-to-end CUDA Driver/Runtime C ABI conformance test resolving entry points
//! via `cuGetProcAddress_v2` and executing a real PTX vector-add kernel on the
//! active Vulkan backend (hardware GPU or Mesa Lavapipe CPU ICD).

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::mem::offset_of;
use core::ptr;
use std::ffi::CString;

use elysian_cuda_vk::abi_driver::cuGetProcAddress_v2;
use elysian_cuda_vk::abi_runtime::{
    __cudaPopCallConfiguration, cudaGetDevice, cudaGetErrorName, cudaPeekAtLastError,
    cudaRuntimeGetVersion, cudaSetDevice,
};
use elysian_cuda_vk::abi_types::{
    CU_GET_PROC_ADDRESS_SUCCESS, CU_MEMORYTYPE_DEVICE, CU_POINTER_ATTRIBUTE_IS_MANAGED,
    CU_POINTER_ATTRIBUTE_MEMORY_TYPE, CU_STREAM_CAPTURE_STATUS_ACTIVE,
    CU_STREAM_CAPTURE_STATUS_NONE, CUuuid, CudaDeviceProp,
};
use elysian_cuda_vk::{
    __cudaPushCallConfiguration, CUcontext, CUdevice, CUdeviceptr, CUfunction, CUgraph,
    CUgraphExec, CUlinkState, CUmodule, CUresult, CUstream, Dim3, cudaGetDeviceProperties,
    cudaGetLastError,
};

const CUDA_SUCCESS: CUresult = 0;

const VEC_ADD_PTX: &str = r#"
.version 8.0
.target sm_80
.address_size 64

.visible .entry vec_add_f32(
    .param .u64 ptr_a,
    .param .u64 ptr_b,
    .param .u64 ptr_c,
    .param .u32 count
)
{
    .reg .pred %p<2>;
    .reg .b32 %r<5>;
    .reg .f32 %f<4>;
    .reg .b64 %rd<8>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ntid.x;
    mad.lo.u32 %r3, %r1, %r2, %r0;
    ld.param.u32 %r4, [count];
    setp.ge.u32 %p0, %r3, %r4;
    @%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_a];
    ld.param.u64 %rd1, [ptr_b];
    ld.param.u64 %rd2, [ptr_c];
    mul.wide.u32 %rd3, %r3, 4;
    add.u64 %rd4, %rd0, %rd3;
    add.u64 %rd5, %rd1, %rd3;
    add.u64 %rd6, %rd2, %rd3;

    ld.global.f32 %f0, [%rd4];
    ld.global.f32 %f1, [%rd5];
    add.f32 %f2, %f0, %f1;
    st.global.f32 [%rd6], %f2;

DONE:
    ret;
}
"#;

unsafe fn resolve<T: Copy>(symbol: &CStr) -> T {
    let mut pfn: *mut c_void = ptr::null_mut();
    let mut status: c_int = -1;
    // SAFETY: Caller supplies a valid NUL-terminated symbol name and matching type `T`.
    let rc = unsafe { cuGetProcAddress_v2(symbol.as_ptr(), &mut pfn, 12040, 0, &mut status) };
    assert_eq!(
        rc,
        CUDA_SUCCESS,
        "cuGetProcAddress_v2 failed for {}",
        symbol.to_string_lossy()
    );
    assert_eq!(status, CU_GET_PROC_ADDRESS_SUCCESS);
    assert!(!pfn.is_null());
    // SAFETY: `pfn` points to the exact exported function matching `T`.
    unsafe { core::mem::transmute_copy(&pfn) }
}

type FnCuInit = unsafe extern "C" fn(c_uint) -> CUresult;
type FnCuDeviceGetCount = unsafe extern "C" fn(*mut c_int) -> CUresult;
type FnCuDeviceGet = unsafe extern "C" fn(*mut CUdevice, c_int) -> CUresult;
type FnCuDeviceGetUuid = unsafe extern "C" fn(*mut CUuuid, CUdevice) -> CUresult;
type FnCuDeviceGetPCIBusId = unsafe extern "C" fn(*mut c_char, c_int, CUdevice) -> CUresult;
type FnCuDeviceGetByPCIBusId = unsafe extern "C" fn(*mut CUdevice, *const c_char) -> CUresult;
type FnCuCtxCreate = unsafe extern "C" fn(*mut CUcontext, c_uint, CUdevice) -> CUresult;
type FnCuCtxPushCurrent = unsafe extern "C" fn(CUcontext) -> CUresult;
type FnCuCtxPopCurrent = unsafe extern "C" fn(*mut CUcontext) -> CUresult;
type FnCuCtxSynchronize = unsafe extern "C" fn() -> CUresult;
type FnCuCtxDestroy = unsafe extern "C" fn(CUcontext) -> CUresult;
type FnCuMemAlloc = unsafe extern "C" fn(*mut CUdeviceptr, usize) -> CUresult;
type FnCuMemFree = unsafe extern "C" fn(CUdeviceptr) -> CUresult;
type FnCuMemGetAddressRange =
    unsafe extern "C" fn(*mut CUdeviceptr, *mut usize, CUdeviceptr) -> CUresult;
type FnCuPointerGetAttribute = unsafe extern "C" fn(*mut c_void, c_int, CUdeviceptr) -> CUresult;
type FnCuMemcpyHtoD = unsafe extern "C" fn(CUdeviceptr, *const c_void, usize) -> CUresult;
type FnCuMemcpyDtoH = unsafe extern "C" fn(*mut c_void, CUdeviceptr, usize) -> CUresult;
type FnCuModuleLoadData = unsafe extern "C" fn(*mut CUmodule, *const c_void) -> CUresult;
type FnCuModuleGetFunction =
    unsafe extern "C" fn(*mut CUfunction, CUmodule, *const c_char) -> CUresult;
type FnCuModuleUnload = unsafe extern "C" fn(CUmodule) -> CUresult;
type FnCuLaunchKernel = unsafe extern "C" fn(
    CUfunction,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    CUstream,
    *mut *mut c_void,
    *mut *mut c_void,
) -> CUresult;
type FnCuStreamCreateWithPriority = unsafe extern "C" fn(*mut CUstream, c_uint, c_int) -> CUresult;
type FnCuStreamBeginCapture = unsafe extern "C" fn(CUstream, c_int) -> CUresult;
type FnCuStreamIsCapturing = unsafe extern "C" fn(CUstream, *mut c_int) -> CUresult;
type FnCuStreamEndCapture = unsafe extern "C" fn(CUstream, *mut CUgraph) -> CUresult;
type FnCuGraphInstantiateWithFlags =
    unsafe extern "C" fn(*mut CUgraphExec, CUgraph, u64) -> CUresult;
type FnCuGraphLaunch = unsafe extern "C" fn(CUgraphExec, CUstream) -> CUresult;
type FnCuGraphExecDestroy = unsafe extern "C" fn(CUgraphExec) -> CUresult;
type FnCuGraphDestroy = unsafe extern "C" fn(CUgraph) -> CUresult;
type FnCuStreamDestroy = unsafe extern "C" fn(CUstream) -> CUresult;
type FnCuLinkCreate =
    unsafe extern "C" fn(c_uint, *mut c_int, *mut *mut c_void, *mut CUlinkState) -> CUresult;
type FnCuLinkAddData = unsafe extern "C" fn(
    CUlinkState,
    c_int,
    *mut c_void,
    usize,
    *const c_char,
    c_uint,
    *mut c_int,
    *mut *mut c_void,
) -> CUresult;
type FnCuLinkComplete = unsafe extern "C" fn(CUlinkState, *mut *mut c_void, *mut usize) -> CUresult;
type FnCuLinkDestroy = unsafe extern "C" fn(CUlinkState) -> CUresult;

#[test]
fn proc_address_v2_end_to_end_vec_add_and_runtime_abi() {
    // SAFETY: Resolving exact exported Driver API signatures via `cuGetProcAddress_v2`.
    unsafe {
        let cu_init: FnCuInit = resolve(c"cuInit");
        let cu_device_get_count: FnCuDeviceGetCount = resolve(c"cuDeviceGetCount");
        let cu_device_get: FnCuDeviceGet = resolve(c"cuDeviceGet");
        let cu_device_get_uuid: FnCuDeviceGetUuid = resolve(c"cuDeviceGetUuid_v2");
        let cu_device_get_pci: FnCuDeviceGetPCIBusId = resolve(c"cuDeviceGetPCIBusId");
        let cu_device_by_pci: FnCuDeviceGetByPCIBusId = resolve(c"cuDeviceGetByPCIBusId");
        let cu_ctx_create: FnCuCtxCreate = resolve(c"cuCtxCreate_v2");
        let cu_ctx_push: FnCuCtxPushCurrent = resolve(c"cuCtxPushCurrent_v2");
        let cu_ctx_pop: FnCuCtxPopCurrent = resolve(c"cuCtxPopCurrent_v2");
        let cu_ctx_sync: FnCuCtxSynchronize = resolve(c"cuCtxSynchronize");
        let cu_ctx_destroy: FnCuCtxDestroy = resolve(c"cuCtxDestroy_v2");
        let cu_mem_alloc: FnCuMemAlloc = resolve(c"cuMemAlloc_v2");
        let cu_mem_free: FnCuMemFree = resolve(c"cuMemFree_v2");
        let cu_mem_range: FnCuMemGetAddressRange = resolve(c"cuMemGetAddressRange_v2");
        let cu_ptr_attr: FnCuPointerGetAttribute = resolve(c"cuPointerGetAttribute");
        let cu_htod: FnCuMemcpyHtoD = resolve(c"cuMemcpyHtoD_v2");
        let cu_dtoh: FnCuMemcpyDtoH = resolve(c"cuMemcpyDtoH_v2");
        let cu_mod_load: FnCuModuleLoadData = resolve(c"cuModuleLoadData");
        let cu_mod_func: FnCuModuleGetFunction = resolve(c"cuModuleGetFunction");
        let cu_mod_unload: FnCuModuleUnload = resolve(c"cuModuleUnload");
        let cu_launch: FnCuLaunchKernel = resolve(c"cuLaunchKernel");
        let cu_stream_create: FnCuStreamCreateWithPriority = resolve(c"cuStreamCreateWithPriority");
        let cu_begin_cap: FnCuStreamBeginCapture = resolve(c"cuStreamBeginCapture_v2");
        let cu_is_cap: FnCuStreamIsCapturing = resolve(c"cuStreamIsCapturing");
        let cu_end_cap: FnCuStreamEndCapture = resolve(c"cuStreamEndCapture");
        let cu_graph_inst: FnCuGraphInstantiateWithFlags = resolve(c"cuGraphInstantiateWithFlags");
        let cu_graph_launch: FnCuGraphLaunch = resolve(c"cuGraphLaunch");
        let cu_graph_exec_destroy: FnCuGraphExecDestroy = resolve(c"cuGraphExecDestroy");
        let cu_graph_destroy: FnCuGraphDestroy = resolve(c"cuGraphDestroy");
        let cu_stream_destroy: FnCuStreamDestroy = resolve(c"cuStreamDestroy_v2");
        let cu_link_create: FnCuLinkCreate = resolve(c"cuLinkCreate_v2");
        let cu_link_add: FnCuLinkAddData = resolve(c"cuLinkAddData_v2");
        let cu_link_complete: FnCuLinkComplete = resolve(c"cuLinkComplete");
        let cu_link_destroy: FnCuLinkDestroy = resolve(c"cuLinkDestroy");

        assert_eq!(cu_init(0), CUDA_SUCCESS);
        let mut count: c_int = 0;
        assert_eq!(cu_device_get_count(&mut count), CUDA_SUCCESS);
        assert!(count >= 1);

        let mut dev: CUdevice = -1;
        assert_eq!(cu_device_get(&mut dev, 0), CUDA_SUCCESS);
        assert_eq!(dev, 0);

        // UUID and PCI bus ID round-trip.
        let mut uuid = CUuuid::default();
        assert_eq!(cu_device_get_uuid(&mut uuid, dev), CUDA_SUCCESS);
        assert_eq!(&uuid.bytes[0..4], b"ELYS");

        let mut bus_id = [0 as c_char; 32];
        assert_eq!(
            cu_device_get_pci(bus_id.as_mut_ptr(), 32, dev),
            CUDA_SUCCESS
        );
        let mut resolved_dev: CUdevice = -1;
        assert_eq!(
            cu_device_by_pci(&mut resolved_dev, bus_id.as_ptr()),
            CUDA_SUCCESS
        );
        assert_eq!(resolved_dev, dev);

        // Runtime device selection + typed `CudaDeviceProp` query.
        assert_eq!(cudaSetDevice(0), CUDA_SUCCESS);
        let mut active_dev: c_int = -1;
        assert_eq!(cudaGetDevice(&mut active_dev), CUDA_SUCCESS);
        assert_eq!(active_dev, 0);
        let mut rt_ver: c_int = 0;
        assert_eq!(cudaRuntimeGetVersion(&mut rt_ver), CUDA_SUCCESS);
        assert_eq!(
            rt_ver,
            elysian_cuda_vk::abi_version::configured_driver_version()
        );

        let mut prop = CudaDeviceProp::default();
        assert_eq!(
            elysian_cuda_vk::cudaGetDeviceProperties_v2((&raw mut prop).cast::<c_void>(), 0),
            CUDA_SUCCESS
        );
        assert_eq!(offset_of!(CudaDeviceProp, warp_size), 308);
        assert!(prop.warp_size >= 1);
        assert_eq!(prop.max_threads_per_block, 1024);
        assert_eq!(prop.major, 8);
        assert_eq!(prop.minor, 0);
        assert!(prop.multi_processor_count >= 1);

        let mut prop_v13 = elysian_cuda_vk::CudaDevicePropV13::default();
        assert_eq!(
            cudaGetDeviceProperties((&raw mut prop_v13).cast::<c_void>(), 0),
            CUDA_SUCCESS
        );
        assert!(prop_v13.warp_size >= 1);
        assert_eq!(prop_v13.major, 8);
        assert_eq!(prop_v13.minor, 0);
        assert!(prop_v13.multi_processor_count >= 1);

        // Context push/pop round-trip.
        let mut ctx: CUcontext = ptr::null_mut();
        assert_eq!(cu_ctx_create(&mut ctx, 0, dev), CUDA_SUCCESS);
        assert_eq!(cu_ctx_push(ctx), CUDA_SUCCESS);
        let mut popped: CUcontext = ptr::null_mut();
        assert_eq!(cu_ctx_pop(&mut popped), CUDA_SUCCESS);
        assert_eq!(popped, ctx);

        // Link PTX through `cuLink*`, then load and run `vec_add_f32`!
        let mut linker: CUlinkState = ptr::null_mut();
        assert_eq!(
            cu_link_create(0, ptr::null_mut(), ptr::null_mut(), &mut linker),
            CUDA_SUCCESS
        );
        assert_eq!(
            cu_link_add(
                linker,
                1,
                VEC_ADD_PTX.as_ptr().cast_mut().cast::<c_void>(),
                VEC_ADD_PTX.len(),
                c"vec_add.ptx".as_ptr(),
                0,
                ptr::null_mut(),
                ptr::null_mut()
            ),
            CUDA_SUCCESS
        );
        let mut linked_img: *mut c_void = ptr::null_mut();
        let mut linked_size: usize = 0;
        assert_eq!(
            cu_link_complete(linker, &mut linked_img, &mut linked_size),
            CUDA_SUCCESS
        );
        assert!(linked_size > VEC_ADD_PTX.len());

        let mut module: CUmodule = ptr::null_mut();
        assert_eq!(cu_mod_load(&mut module, linked_img), CUDA_SUCCESS);
        assert_eq!(cu_link_destroy(linker), CUDA_SUCCESS);

        let entry = CString::new("vec_add_f32").unwrap();
        let mut func: CUfunction = ptr::null_mut();
        assert_eq!(cu_mod_func(&mut func, module, entry.as_ptr()), CUDA_SUCCESS);

        const N: usize = 64;
        let bytes = N * core::mem::size_of::<f32>();
        let a: Vec<f32> = (0..N).map(|i| i as f32 * 1.5).collect();
        let b: Vec<f32> = (0..N).map(|i| (N - i) as f32 * 0.25).collect();
        let mut c = vec![0.0f32; N];

        let mut d_a: CUdeviceptr = 0;
        let mut d_b: CUdeviceptr = 0;
        let mut d_c: CUdeviceptr = 0;
        assert_eq!(cu_mem_alloc(&mut d_a, bytes), CUDA_SUCCESS);
        assert_eq!(cu_mem_alloc(&mut d_b, bytes), CUDA_SUCCESS);
        assert_eq!(cu_mem_alloc(&mut d_c, bytes), CUDA_SUCCESS);

        // Address range & pointer attributes check.
        let mut base: CUdeviceptr = 0;
        let mut sz: usize = 0;
        assert_eq!(cu_mem_range(&mut base, &mut sz, d_a + 16), CUDA_SUCCESS);
        assert_eq!(base, d_a);
        assert_eq!(sz, bytes);

        let mut mem_ty: c_int = -1;
        assert_eq!(
            cu_ptr_attr(
                (&raw mut mem_ty).cast::<c_void>(),
                CU_POINTER_ATTRIBUTE_MEMORY_TYPE,
                d_a
            ),
            CUDA_SUCCESS
        );
        assert_eq!(mem_ty, CU_MEMORYTYPE_DEVICE);

        let mut is_managed: c_int = -1;
        assert_eq!(
            cu_ptr_attr(
                (&raw mut is_managed).cast::<c_void>(),
                CU_POINTER_ATTRIBUTE_IS_MANAGED,
                d_a
            ),
            CUDA_SUCCESS
        );
        assert_eq!(is_managed, 0);

        assert_eq!(
            cu_htod(d_a, a.as_ptr().cast::<c_void>(), bytes),
            CUDA_SUCCESS
        );
        assert_eq!(
            cu_htod(d_b, b.as_ptr().cast::<c_void>(), bytes),
            CUDA_SUCCESS
        );

        let mut count_arg: u32 = N as u32;
        let mut args: [*mut c_void; 4] = [
            (&raw mut d_a).cast::<c_void>(),
            (&raw mut d_b).cast::<c_void>(),
            (&raw mut d_c).cast::<c_void>(),
            (&raw mut count_arg).cast::<c_void>(),
        ];
        assert_eq!(
            cu_launch(
                func,
                1,
                1,
                1,
                N as c_uint,
                1,
                1,
                0,
                ptr::null_mut(),
                args.as_mut_ptr(),
                ptr::null_mut()
            ),
            CUDA_SUCCESS
        );
        assert_eq!(cu_ctx_sync(), CUDA_SUCCESS);
        assert_eq!(
            cu_dtoh(c.as_mut_ptr().cast::<c_void>(), d_c, bytes),
            CUDA_SUCCESS
        );

        for i in 0..N {
            let want = a[i] + b[i];
            assert!(
                (c[i] - want).abs() <= 1e-6,
                "vec_add mismatch at {i}: got={} want={want}",
                c[i]
            );
        }

        // Stream capture + graph lifecycle.
        let mut stream: CUstream = ptr::null_mut();
        assert_eq!(cu_stream_create(&mut stream, 0, -1), CUDA_SUCCESS);
        let mut cap_status: c_int = -1;
        assert_eq!(cu_is_cap(stream, &mut cap_status), CUDA_SUCCESS);
        assert_eq!(cap_status, CU_STREAM_CAPTURE_STATUS_NONE);
        assert_eq!(cu_begin_cap(stream, 0), CUDA_SUCCESS);
        assert_eq!(cu_is_cap(stream, &mut cap_status), CUDA_SUCCESS);
        assert_eq!(cap_status, CU_STREAM_CAPTURE_STATUS_ACTIVE);
        let mut graph: CUgraph = ptr::null_mut();
        assert_eq!(cu_end_cap(stream, &mut graph), CUDA_SUCCESS);
        let mut exec: CUgraphExec = ptr::null_mut();
        assert_eq!(cu_graph_inst(&mut exec, graph, 0), CUDA_SUCCESS);
        assert_eq!(cu_graph_launch(exec, stream), CUDA_SUCCESS);
        assert_eq!(cu_graph_exec_destroy(exec), CUDA_SUCCESS);
        assert_eq!(cu_graph_destroy(graph), CUDA_SUCCESS);
        assert_eq!(cu_stream_destroy(stream), CUDA_SUCCESS);

        // Call-configuration push/pop + error name.
        assert_eq!(
            __cudaPushCallConfiguration(
                Dim3 { x: 1, y: 1, z: 1 },
                Dim3 {
                    x: N as u32,
                    y: 1,
                    z: 1
                },
                0,
                ptr::null_mut()
            ),
            0
        );
        let mut g = Dim3 { x: 0, y: 0, z: 0 };
        let mut bdim = Dim3 { x: 0, y: 0, z: 0 };
        let mut smem = 0usize;
        let mut st: CUstream = ptr::null_mut();
        assert_eq!(
            __cudaPopCallConfiguration(&mut g, &mut bdim, &mut smem, &mut st),
            CUDA_SUCCESS
        );
        assert_eq!(bdim.x, N as u32);
        assert_eq!(cudaPeekAtLastError(), CUDA_SUCCESS);
        assert_eq!(cudaGetLastError(), CUDA_SUCCESS);
        assert_eq!(
            CStr::from_ptr(cudaGetErrorName(CUDA_SUCCESS))
                .to_str()
                .unwrap(),
            "CUDA_SUCCESS"
        );

        assert_eq!(cu_mem_free(d_a), CUDA_SUCCESS);
        assert_eq!(cu_mem_free(d_b), CUDA_SUCCESS);
        assert_eq!(cu_mem_free(d_c), CUDA_SUCCESS);
        assert_eq!(cu_mod_unload(module), CUDA_SUCCESS);
        assert_eq!(cu_ctx_destroy(ctx), CUDA_SUCCESS);
    }
}
