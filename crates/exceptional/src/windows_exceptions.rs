//! Exception handling for Windows

#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec::Vec};
use core::{
    cell::Cell,
    fmt::{self, Display, Formatter},
    mem,
    ptr::{self, NonNull},
    sync::atomic::{AtomicPtr, Ordering},
};
use std::{
    os::raw::{c_long, c_void},
    sync::Mutex,
};

use libafl_core::Error;
use num_enum::FromPrimitive;
pub use windows::Win32::{
    Foundation::NTSTATUS,
    System::{
        Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, PHANDLER_ROUTINE, SetConsoleCtrlHandler},
        Diagnostics::Debug::{
            AddVectoredExceptionHandler, EXCEPTION_POINTERS, EXCEPTION_RECORD,
            UnhandledExceptionFilter,
        },
        Threading::{IsProcessorFeaturePresent, PROCESSOR_FEATURE_ID},
    },
};
pub use windows_core::BOOL;

/// The special exit code when the target exited through ctrl-c
pub const CTRL_C_EXIT: i32 = -1073741510;

/// For VEH
const EXCEPTION_CONTINUE_SEARCH: c_long = 0;

// For SEH
// const EXCEPTION_EXECUTE_HANDLER: c_long = 1;

pub const SIGINT: i32 = 2;
pub const SIGILL: i32 = 4;
pub const SIGABRT_COMPAT: i32 = 6;
pub const SIGFPE: i32 = 8;
pub const SIGSEGV: i32 = 11;
pub const SIGTERM: i32 = 15;
pub const SIGBREAK: i32 = 21;
pub const SIGABRT: i32 = 22;
pub const SIGABRT2: i32 = 22;

pub const STATUS_WAIT_0: i32 = 0x00000000;
pub const STATUS_ABANDONED_WAIT_0: i32 = 0x00000080;
pub const STATUS_USER_APC: i32 = 0x000000C0;
pub const STATUS_TIMEOUT: i32 = 0x00000102;
pub const STATUS_PENDING: i32 = 0x00000103;
pub const STATUS_SEGMENT_NOTIFICATION: i32 = 0x40000005;
pub const STATUS_FATAL_APP_EXIT: i32 = 0x40000015;
pub const STATUS_GUARD_PAGE_VIOLATION: i32 = 0x80000001;
pub const STATUS_DATATYPE_MISALIGNMENT: i32 = 0x80000002;
pub const STATUS_BREAKPOINT: i32 = 0x80000003;
pub const STATUS_SINGLE_STEP: i32 = 0x80000004;
pub const STATUS_LONGJUMP: i32 = 0x80000026;
pub const STATUS_UNWIND_CONSOLIDATE: i32 = 0x80000029;
pub const STATUS_ACCESS_VIOLATION: i32 = 0xC0000005;
pub const STATUS_IN_PAGE_ERROR: i32 = 0xC0000006;
pub const STATUS_INVALID_HANDLE: i32 = 0xC0000008;
pub const STATUS_NO_MEMORY: i32 = 0xC0000017;
pub const STATUS_ILLEGAL_INSTRUCTION: i32 = 0xC000001D;
pub const STATUS_NONCONTINUABLE_EXCEPTION: i32 = 0xC0000025;
pub const STATUS_INVALID_DISPOSITION: i32 = 0xC0000026;
pub const STATUS_ARRAY_BOUNDS_EXCEEDED: i32 = 0xC000008C;
pub const STATUS_FLOAT_DENORMAL_OPERAND: i32 = 0xC000008D;
pub const STATUS_FLOAT_DIVIDE_BY_ZERO: i32 = 0xC000008E;
pub const STATUS_FLOAT_INEXACT_RESULT: i32 = 0xC000008F;
pub const STATUS_FLOAT_INVALID_OPERATION: i32 = 0xC0000090;
pub const STATUS_FLOAT_OVERFLOW: i32 = 0xC0000091;
pub const STATUS_FLOAT_STACK_CHECK: i32 = 0xC0000092;
pub const STATUS_FLOAT_UNDERFLOW: i32 = 0xC0000093;
pub const STATUS_INTEGER_DIVIDE_BY_ZERO: i32 = 0xC0000094;
pub const STATUS_INTEGER_OVERFLOW: i32 = 0xC0000095;
pub const STATUS_PRIVILEGED_INSTRUCTION: i32 = 0xC0000096;
pub const STATUS_STACK_OVERFLOW: i32 = 0xC00000FD;
pub const STATUS_DLL_NOT_FOUND: i32 = 0xC0000135;
pub const STATUS_ORDINAL_NOT_FOUND: i32 = 0xC0000138;
pub const STATUS_ENTRYPOINT_NOT_FOUND: i32 = 0xC0000139;
pub const STATUS_CONTROL_C_EXIT: i32 = 0xC000013A;
pub const STATUS_DLL_INIT_FAILED: i32 = 0xC0000142;
pub const STATUS_FLOAT_MULTIPLE_FAULTS: i32 = 0xC00002B4;
pub const STATUS_FLOAT_MULTIPLE_TRAPS: i32 = 0xC00002B5;
pub const STATUS_REG_NAT_CONSUMPTION: i32 = 0xC00002C9;
pub const STATUS_HEAP_CORRUPTION: i32 = 0xC0000374;
pub const STATUS_STACK_BUFFER_OVERRUN: i32 = 0xC0000409;
pub const STATUS_INVALID_CRUNTIME_PARAMETER: i32 = 0xC0000417;
pub const STATUS_ASSERTION_FAILURE: i32 = 0xC0000420;
pub const STATUS_SXS_EARLY_DEACTIVATION: i32 = 0xC015000F;
pub const STATUS_SXS_INVALID_DEACTIVATION: i32 = 0xC0150010;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC0000002;

pub const STATUS_WX86_UNSIMULATE: i32 = 0x4000001C;
pub const STATUS_WX86_CONTINUE: i32 = 0x4000001D;
pub const STATUS_WX86_SINGLE_STEP: i32 = 0x4000001E;
pub const STATUS_WX86_BREAKPOINT: i32 = 0x4000001F;
pub const STATUS_WX86_EXCEPTION_CONTINUE: i32 = 0x40000020;
pub const STATUS_WX86_EXCEPTION_LASTCHANCE: i32 = 0x40000021;
pub const STATUS_WX86_EXCEPTION_CHAIN: i32 = 0x40000022;
pub const STATUS_WX86_CREATEWX86TIB: i32 = 0x40000028;
pub const DBG_TERMINATE_THREAD: i32 = 0x40010003;
pub const DBG_TERMINATE_PROCESS: i32 = 0x40010004;
pub const DBG_CONTROL_C: i32 = 0x40010005;
pub const DBG_PRINTEXCEPTION_C: i32 = 0x40010006;
pub const DBG_RIPEXCEPTION: i32 = 0x40010007;
pub const DBG_CONTROL_BREAK: i32 = 0x40010008;
pub const DBG_COMMAND_EXCEPTION: i32 = 0x40010009;
pub const DBG_PRINTEXCEPTION_WIDE_C: i32 = 0x4001000A;
pub const EXCEPTION_RO_ORIGINATEERROR: i32 = 0x40080201;
pub const EXCEPTION_RO_TRANSFORMERROR: i32 = 0x40080202;
pub const MS_VC_EXCEPTION: i32 = 0x406D1388;
pub const DBG_EXCEPTION_NOT_HANDLED: i32 = 0x80010001;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000000D;
pub const STATUS_ILLEGAL_FLOAT_CONTEXT: i32 = 0xC000014A;
pub const EXCEPTION_POSSIBLE_DEADLOCK: i32 = 0xC0000194;
pub const STATUS_INVALID_EXCEPTION_HANDLER: i32 = 0xC00001A5;
pub const STATUS_DATATYPE_MISALIGNMENT_ERROR: i32 = 0xC00002C5;
pub const STATUS_USER_CALLBACK: i32 = 0xC000041D;
pub const CLR_EXCEPTION: i32 = 0xE0434352;
pub const CPP_EH_EXCEPTION: i32 = 0xE06D7363;
pub const VCPP_EXCEPTION_ERROR_INVALID_PARAMETER: i32 = 0xC06D0057;
pub const VCPP_EXCEPTION_ERROR_MOD_NOT_FOUND: i32 = 0xC06D007E;
pub const VCPP_EXCEPTION_ERROR_PROC_NOT_FOUND: i32 = 0xC06D007F;

#[derive(Debug, FromPrimitive, Copy, Clone)]
#[repr(i32)]
pub enum ExceptionCode {
    WaitZero = STATUS_WAIT_0,
    AbandonedWaitZero = STATUS_ABANDONED_WAIT_0,
    UserApc = STATUS_USER_APC,
    Timeout = STATUS_TIMEOUT,
    Pending = STATUS_PENDING,
    SegmentNotification = STATUS_SEGMENT_NOTIFICATION,
    FatalAppExit = STATUS_FATAL_APP_EXIT,
    GuardPageViolation = STATUS_GUARD_PAGE_VIOLATION,
    DatatypeMisalignment = STATUS_DATATYPE_MISALIGNMENT,
    Breakpoint = STATUS_BREAKPOINT,
    SingleStep = STATUS_SINGLE_STEP,
    Longjump = STATUS_LONGJUMP,
    UnwindConsolidate = STATUS_UNWIND_CONSOLIDATE,
    AccessViolation = STATUS_ACCESS_VIOLATION,
    InPageError = STATUS_IN_PAGE_ERROR,
    InvalidHandle = STATUS_INVALID_HANDLE,
    NoMemory = STATUS_NO_MEMORY,
    IllegalInstruction = STATUS_ILLEGAL_INSTRUCTION,
    NoncontinuableException = STATUS_NONCONTINUABLE_EXCEPTION,
    InvalidDisposition = STATUS_INVALID_DISPOSITION,
    ArrayBoundsExceeded = STATUS_ARRAY_BOUNDS_EXCEEDED,
    FloatDenormalOperand = STATUS_FLOAT_DENORMAL_OPERAND,
    FloatDivideByZero = STATUS_FLOAT_DIVIDE_BY_ZERO,
    FloatInexactResult = STATUS_FLOAT_INEXACT_RESULT,
    FloatInvalidOperation = STATUS_FLOAT_INVALID_OPERATION,
    FloatOverflow = STATUS_FLOAT_OVERFLOW,
    FloatStackCheck = STATUS_FLOAT_STACK_CHECK,
    FloatUnderflow = STATUS_FLOAT_UNDERFLOW,
    IntegerDivideByZero = STATUS_INTEGER_DIVIDE_BY_ZERO,
    IntegerOverflow = STATUS_INTEGER_OVERFLOW,
    PrivilegedInstruction = STATUS_PRIVILEGED_INSTRUCTION,
    StackOverflow = STATUS_STACK_OVERFLOW,
    DllNotFound = STATUS_DLL_NOT_FOUND,
    OrdinalNotFound = STATUS_ORDINAL_NOT_FOUND,
    EntrypointNotFound = STATUS_ENTRYPOINT_NOT_FOUND,
    ControlCExit = STATUS_CONTROL_C_EXIT,
    DllInitFailed = STATUS_DLL_INIT_FAILED,
    FloatMultipleFaults = STATUS_FLOAT_MULTIPLE_FAULTS,
    FloatMultipleTraps = STATUS_FLOAT_MULTIPLE_TRAPS,
    RegNatConsumption = STATUS_REG_NAT_CONSUMPTION,
    HeapCorruption = STATUS_HEAP_CORRUPTION,
    StackBufferOverrun = STATUS_STACK_BUFFER_OVERRUN,
    InvalidCruntimeParameter = STATUS_INVALID_CRUNTIME_PARAMETER,
    AssertionFailure = STATUS_ASSERTION_FAILURE,
    SxsEarlyDeactivation = STATUS_SXS_EARLY_DEACTIVATION,
    SxsInvalidDeactivation = STATUS_SXS_INVALID_DEACTIVATION,
    NotImplemented = STATUS_NOT_IMPLEMENTED,

    Wx86Unsimulate = STATUS_WX86_UNSIMULATE,
    Wx86Continue = STATUS_WX86_CONTINUE,
    Wx86SingleStep = STATUS_WX86_SINGLE_STEP,
    Wx86Breakpoint = STATUS_WX86_BREAKPOINT,
    Wx86ExceptionContinue = STATUS_WX86_EXCEPTION_CONTINUE,
    Wx86ExceptionLastchance = STATUS_WX86_EXCEPTION_LASTCHANCE,
    Wx86ExceptionChain = STATUS_WX86_EXCEPTION_CHAIN,
    Wx86Createwx86Tib = STATUS_WX86_CREATEWX86TIB,
    DbgTerminateThread = DBG_TERMINATE_THREAD,
    DbgTerminateProcess = DBG_TERMINATE_PROCESS,
    DbgControlC = DBG_CONTROL_C,
    DbgPrintexceptionC = DBG_PRINTEXCEPTION_C,
    DbgRipexception = DBG_RIPEXCEPTION,
    DbgControlBreak = DBG_CONTROL_BREAK,
    DbgCommandException = DBG_COMMAND_EXCEPTION,
    DbgPrintexceptionWideC = DBG_PRINTEXCEPTION_WIDE_C,
    ExceptionRoOriginateError = EXCEPTION_RO_ORIGINATEERROR,
    ExceptionRoTransformError = EXCEPTION_RO_TRANSFORMERROR,
    MsVcException = MS_VC_EXCEPTION,
    DbgExceptionNotHandled = DBG_EXCEPTION_NOT_HANDLED,
    InvalidParameter = STATUS_INVALID_PARAMETER,
    IllegalFloatContext = STATUS_ILLEGAL_FLOAT_CONTEXT,
    ExceptionPossibleDeadlock = EXCEPTION_POSSIBLE_DEADLOCK,
    InvalidExceptionHandler = STATUS_INVALID_EXCEPTION_HANDLER,
    DatatypeMisalignmentError = STATUS_DATATYPE_MISALIGNMENT_ERROR,
    UserCallback = STATUS_USER_CALLBACK,
    ClrException = CLR_EXCEPTION,
    CppEhException = CPP_EH_EXCEPTION,
    VcppExceptionErrorInvalidParameter = VCPP_EXCEPTION_ERROR_INVALID_PARAMETER,
    VcppExceptionErrorModNotFound = VCPP_EXCEPTION_ERROR_MOD_NOT_FOUND,
    VcppExceptionErrorProcNotFound = VCPP_EXCEPTION_ERROR_PROC_NOT_FOUND,
    #[default]
    Others,
}

pub static CRASH_EXCEPTIONS: &[ExceptionCode] = &[
    ExceptionCode::AccessViolation,
    ExceptionCode::ArrayBoundsExceeded,
    ExceptionCode::FloatDivideByZero,
    ExceptionCode::GuardPageViolation,
    ExceptionCode::IllegalInstruction,
    ExceptionCode::InPageError,
    ExceptionCode::IntegerDivideByZero,
    ExceptionCode::InvalidHandle,
    ExceptionCode::NoncontinuableException,
    ExceptionCode::PrivilegedInstruction,
    ExceptionCode::StackOverflow,
    ExceptionCode::HeapCorruption,
    ExceptionCode::StackBufferOverrun,
    ExceptionCode::AssertionFailure,
];

impl PartialEq for ExceptionCode {
    fn eq(&self, other: &Self) -> bool {
        *self as i32 == *other as i32
    }
}

impl Eq for ExceptionCode {}

unsafe impl Sync for ExceptionCode {}

impl Display for ExceptionCode {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            ExceptionCode::WaitZero => write!(f, "STATUS_WAIT_0"),
            ExceptionCode::AbandonedWaitZero => write!(f, "STATUS_ABANDONED_WAIT_0"),
            ExceptionCode::UserApc => write!(f, "STATUS_USER_APC"),
            ExceptionCode::Timeout => write!(f, "STATUS_TIMEOUT"),
            ExceptionCode::Pending => write!(f, "STATUS_PENDING"),
            ExceptionCode::SegmentNotification => write!(f, "STATUS_SEGMENT_NOTIFICATION"),
            ExceptionCode::FatalAppExit => write!(f, "STATUS_FATAL_APP_EXIT"),
            ExceptionCode::GuardPageViolation => write!(f, "STATUS_GUARD_PAGE_VIOLATION"),
            ExceptionCode::DatatypeMisalignment => write!(f, "STATUS_DATATYPE_MISALIGNMENT"),
            ExceptionCode::Breakpoint => write!(f, "STATUS_BREAKPOINT"),
            ExceptionCode::SingleStep => write!(f, "STATUS_SINGLE_STEP"),
            ExceptionCode::Longjump => write!(f, "STATUS_LONGJUMP"),
            ExceptionCode::UnwindConsolidate => write!(f, "STATUS_UNWIND_CONSOLIDATE"),
            ExceptionCode::AccessViolation => write!(f, "STATUS_ACCESS_VIOLATION"),
            ExceptionCode::InPageError => write!(f, "STATUS_IN_PAGE_ERROR"),
            ExceptionCode::InvalidHandle => write!(f, "STATUS_INVALID_HANDLE"),
            ExceptionCode::NoMemory => write!(f, "STATUS_NO_MEMORY"),
            ExceptionCode::IllegalInstruction => write!(f, "STATUS_ILLEGAL_INSTRUCTION"),
            ExceptionCode::NoncontinuableException => write!(f, "STATUS_NONCONTINUABLE_EXCEPTION"),
            ExceptionCode::InvalidDisposition => write!(f, "STATUS_INVALID_DISPOSITION"),
            ExceptionCode::ArrayBoundsExceeded => write!(f, "STATUS_ARRAY_BOUNDS_EXCEEDED"),
            ExceptionCode::FloatDenormalOperand => write!(f, "STATUS_FLOAT_DENORMAL_OPERAND"),
            ExceptionCode::FloatDivideByZero => write!(f, "STATUS_FLOAT_DIVIDE_BY_ZERO"),
            ExceptionCode::FloatInexactResult => write!(f, "STATUS_FLOAT_INEXACT_RESULT"),
            ExceptionCode::FloatInvalidOperation => write!(f, "STATUS_FLOAT_INVALID_OPERATION"),
            ExceptionCode::FloatOverflow => write!(f, "STATUS_FLOAT_OVERFLOW"),
            ExceptionCode::FloatStackCheck => write!(f, "STATUS_FLOAT_STACK_CHECK"),
            ExceptionCode::FloatUnderflow => write!(f, "STATUS_FLOAT_UNDERFLOW"),
            ExceptionCode::IntegerDivideByZero => write!(f, "STATUS_INTEGER_DIVIDE_BY_ZERO"),
            ExceptionCode::IntegerOverflow => write!(f, "STATUS_INTEGER_OVERFLOW"),
            ExceptionCode::PrivilegedInstruction => write!(f, "STATUS_PRIVILEGED_INSTRUCTION"),
            ExceptionCode::StackOverflow => write!(f, "STATUS_STACK_OVERFLOW"),
            ExceptionCode::DllNotFound => write!(f, "STATUS_DLL_NOT_FOUND"),
            ExceptionCode::OrdinalNotFound => write!(f, "STATUS_ORDINAL_NOT_FOUND"),
            ExceptionCode::EntrypointNotFound => write!(f, "STATUS_ENTRYPOINT_NOT_FOUND"),
            ExceptionCode::ControlCExit => write!(f, "STATUS_CONTROL_C_EXIT"),
            ExceptionCode::DllInitFailed => write!(f, "STATUS_DLL_INIT_FAILED"),
            ExceptionCode::FloatMultipleFaults => write!(f, "STATUS_FLOAT_MULTIPLE_FAULTS"),
            ExceptionCode::FloatMultipleTraps => write!(f, "STATUS_FLOAT_MULTIPLE_TRAPS"),
            ExceptionCode::RegNatConsumption => write!(f, "STATUS_REG_NAT_CONSUMPTION"),
            ExceptionCode::HeapCorruption => write!(f, "STATUS_HEAP_CORRUPTION"),
            ExceptionCode::StackBufferOverrun => write!(f, "STATUS_STACK_BUFFER_OVERRUN"),
            ExceptionCode::InvalidCruntimeParameter => {
                write!(f, "STATUS_INVALID_CRUNTIME_PARAMETER")
            }
            ExceptionCode::AssertionFailure => write!(f, "STATUS_ASSERTION_FAILURE"),
            ExceptionCode::SxsEarlyDeactivation => write!(f, "STATUS_SXS_EARLY_DEACTIVATION"),
            ExceptionCode::SxsInvalidDeactivation => write!(f, "STATUS_SXS_INVALID_DEACTIVATION"),
            ExceptionCode::NotImplemented => write!(f, "STATUS_NOT_IMPLEMENTED"),
            ExceptionCode::Wx86Unsimulate => write!(f, "STATUS_WX86_UNSIMULATE"),
            ExceptionCode::Wx86Continue => write!(f, "STATUS_WX86_CONTINUE"),
            ExceptionCode::Wx86SingleStep => write!(f, "STATUS_WX86_SINGLE_STEP"),
            ExceptionCode::Wx86Breakpoint => write!(f, "STATUS_WX86_BREAKPOINT"),
            ExceptionCode::Wx86ExceptionContinue => write!(f, "STATUS_WX86_EXCEPTION_CONTINUE"),
            ExceptionCode::Wx86ExceptionLastchance => write!(f, "STATUS_WX86_EXCEPTION_LASTCHANCE"),
            ExceptionCode::Wx86ExceptionChain => write!(f, "STATUS_WX86_EXCEPTION_CHAIN"),
            ExceptionCode::Wx86Createwx86Tib => write!(f, "STATUS_WX86_CREATEWX86TIB"),
            ExceptionCode::DbgTerminateThread => write!(f, "DBG_TERMINATE_THREAD"),
            ExceptionCode::DbgTerminateProcess => write!(f, "DBG_TERMINATE_PROCESS"),
            ExceptionCode::DbgControlC => write!(f, "DBG_CONTROL_C"),
            ExceptionCode::DbgPrintexceptionC => write!(f, "DBG_PRINTEXCEPTION_C"),
            ExceptionCode::DbgRipexception => write!(f, "DBG_RIPEXCEPTION"),
            ExceptionCode::DbgControlBreak => write!(f, "DBG_CONTROL_BREAK"),
            ExceptionCode::DbgCommandException => write!(f, "DBG_COMMAND_EXCEPTION"),
            ExceptionCode::DbgPrintexceptionWideC => write!(f, "DBG_PRINTEXCEPTION_WIDE_C"),
            ExceptionCode::ExceptionRoOriginateError => write!(f, "EXCEPTION_RO_ORIGINATEERROR"),
            ExceptionCode::ExceptionRoTransformError => write!(f, "EXCEPTION_RO_TRANSFORMERROR"),
            ExceptionCode::MsVcException => write!(f, "MS_VC_EXCEPTION"),
            ExceptionCode::DbgExceptionNotHandled => write!(f, "DBG_EXCEPTION_NOT_HANDLED"),
            ExceptionCode::InvalidParameter => write!(f, "STATUS_INVALID_PARAMETER"),
            ExceptionCode::IllegalFloatContext => write!(f, "STATUS_ILLEGAL_FLOAT_CONTEXT"),
            ExceptionCode::ExceptionPossibleDeadlock => write!(f, "EXCEPTION_POSSIBLE_DEADLOCK"),
            ExceptionCode::InvalidExceptionHandler => write!(f, "STATUS_INVALID_EXCEPTION_HANDLER"),
            ExceptionCode::DatatypeMisalignmentError => {
                write!(f, "STATUS_DATATYPE_MISALIGNMENT_ERROR")
            }
            ExceptionCode::UserCallback => write!(f, "STATUS_USER_CALLBACK"),
            ExceptionCode::ClrException => write!(f, "CLR_EXCEPTION"),
            ExceptionCode::CppEhException => write!(f, "CPP_EH_EXCEPTION"),
            ExceptionCode::VcppExceptionErrorInvalidParameter => {
                write!(f, "VCPP_EXCEPTION_ERROR_INVALID_PARAMETER")
            }
            ExceptionCode::VcppExceptionErrorModNotFound => {
                write!(f, "VCPP_EXCEPTION_ERROR_MOD_NOT_FOUND")
            }
            ExceptionCode::VcppExceptionErrorProcNotFound => {
                write!(f, "VCPP_EXCEPTION_ERROR_PROC_NOT_FOUND")
            }
            ExceptionCode::Others => write!(f, "Unknown exception code"),
        }
    }
}

pub static EXCEPTION_CODES_MAPPING: [ExceptionCode; 79] = [
    ExceptionCode::WaitZero,
    ExceptionCode::AbandonedWaitZero,
    ExceptionCode::UserApc,
    ExceptionCode::Timeout,
    ExceptionCode::Pending,
    ExceptionCode::SegmentNotification,
    ExceptionCode::FatalAppExit,
    ExceptionCode::GuardPageViolation,
    ExceptionCode::DatatypeMisalignment,
    ExceptionCode::Breakpoint,
    ExceptionCode::SingleStep,
    ExceptionCode::Longjump,
    ExceptionCode::UnwindConsolidate,
    ExceptionCode::AccessViolation,
    ExceptionCode::InPageError,
    ExceptionCode::InvalidHandle,
    ExceptionCode::NoMemory,
    ExceptionCode::IllegalInstruction,
    ExceptionCode::NoncontinuableException,
    ExceptionCode::InvalidDisposition,
    ExceptionCode::ArrayBoundsExceeded,
    ExceptionCode::FloatDenormalOperand,
    ExceptionCode::FloatDivideByZero,
    ExceptionCode::FloatInexactResult,
    ExceptionCode::FloatInvalidOperation,
    ExceptionCode::FloatOverflow,
    ExceptionCode::FloatStackCheck,
    ExceptionCode::FloatUnderflow,
    ExceptionCode::IntegerDivideByZero,
    ExceptionCode::IntegerOverflow,
    ExceptionCode::PrivilegedInstruction,
    ExceptionCode::StackOverflow,
    ExceptionCode::DllNotFound,
    ExceptionCode::OrdinalNotFound,
    ExceptionCode::EntrypointNotFound,
    ExceptionCode::ControlCExit,
    ExceptionCode::DllInitFailed,
    ExceptionCode::FloatMultipleFaults,
    ExceptionCode::FloatMultipleTraps,
    ExceptionCode::RegNatConsumption,
    ExceptionCode::HeapCorruption,
    ExceptionCode::StackBufferOverrun,
    ExceptionCode::InvalidCruntimeParameter,
    ExceptionCode::AssertionFailure,
    ExceptionCode::SxsEarlyDeactivation,
    ExceptionCode::SxsInvalidDeactivation,
    ExceptionCode::NotImplemented,
    ExceptionCode::Wx86Unsimulate,
    ExceptionCode::Wx86Continue,
    ExceptionCode::Wx86SingleStep,
    ExceptionCode::Wx86Breakpoint,
    ExceptionCode::Wx86ExceptionContinue,
    ExceptionCode::Wx86ExceptionLastchance,
    ExceptionCode::Wx86ExceptionChain,
    ExceptionCode::Wx86Createwx86Tib,
    ExceptionCode::DbgTerminateThread,
    ExceptionCode::DbgTerminateProcess,
    ExceptionCode::DbgControlC,
    ExceptionCode::DbgPrintexceptionC,
    ExceptionCode::DbgRipexception,
    ExceptionCode::DbgControlBreak,
    ExceptionCode::DbgCommandException,
    ExceptionCode::DbgPrintexceptionWideC,
    ExceptionCode::ExceptionRoOriginateError,
    ExceptionCode::ExceptionRoTransformError,
    ExceptionCode::MsVcException,
    ExceptionCode::DbgExceptionNotHandled,
    ExceptionCode::InvalidParameter,
    ExceptionCode::IllegalFloatContext,
    ExceptionCode::ExceptionPossibleDeadlock,
    ExceptionCode::InvalidExceptionHandler,
    ExceptionCode::DatatypeMisalignmentError,
    ExceptionCode::UserCallback,
    ExceptionCode::ClrException,
    ExceptionCode::CppEhException,
    ExceptionCode::VcppExceptionErrorInvalidParameter,
    ExceptionCode::VcppExceptionErrorModNotFound,
    ExceptionCode::VcppExceptionErrorProcNotFound,
    ExceptionCode::Others,
];

#[cfg(feature = "alloc")]
pub trait ExceptionHandler: Sync {
    /// Handle an exception
    ///
    /// # Safety
    /// This is generally not safe to call. It should only be called through the exception/signal it was registered for.
    /// `exception_pointers` may be null or synthetic on C runtime signal paths (e.g. `SIGABRT`), so implementations
    /// must validate pointer fields defensively before dereferencing.
    unsafe fn handle(
        &self,
        exception_code: ExceptionCode,
        exception_pointers: *mut EXCEPTION_POINTERS,
    );
    /// Return a list of exceptions to handle
    fn exceptions(&self) -> Vec<ExceptionCode>;
}

struct HandlerHolder(*const dyn ExceptionHandler);

pub const EXCEPTION_HANDLERS_SIZE: usize = 96;

static EXCEPTION_HANDLERS: [AtomicPtr<HandlerHolder>; EXCEPTION_HANDLERS_SIZE] =
    [const { AtomicPtr::new(ptr::null_mut()) }; EXCEPTION_HANDLERS_SIZE];
static VEH_INSTALLED: Mutex<bool> = Mutex::new(false);

std::thread_local! {
    /// Prevents same-thread VEH re-entrancy (e.g. MSVC `CPP_EH_EXCEPTION` from a panic inside a
    /// handler) from recursively re-entering the handler.
    static IN_EXCEPTION_HANDLER: Cell<bool> = const { Cell::new(false) };
}

struct ExceptionHandlerGuard;

impl Drop for ExceptionHandlerGuard {
    fn drop(&mut self) {
        IN_EXCEPTION_HANDLER.set(false);
    }
}

/// # Safety
/// Registered `EXCEPTION_HANDLERS` entries must come from [`setup_exception_handler`] without
/// concurrent aliasing on the inner handler, and `exception_pointers` must be null or point to a
/// valid `EXCEPTION_POINTERS` for the callback's duration.
unsafe fn internal_handle_exception(
    exception_code: ExceptionCode,
    exception_pointers: *mut EXCEPTION_POINTERS,
) -> i32 {
    if IN_EXCEPTION_HANDLER.replace(true) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let _guard = ExceptionHandlerGuard;

    let Some(index) = EXCEPTION_CODES_MAPPING
        .iter()
        .position(|x| *x == exception_code)
    else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let holder_ptr = EXCEPTION_HANDLERS[index].load(Ordering::Acquire);
    // # Safety
    // Non-null `EXCEPTION_HANDLERS` pointers come from `Box::into_raw` published with `Release`
    // ordering in `setup_exception_handler` and remain valid for `'static`.
    if let Some(holder) = unsafe { holder_ptr.as_ref() } {
        log::info!(
            "{:?}: Handling exception {exception_code}",
            std::process::id()
        );
        // # Safety
        // `holder.0` was validated non-null and aligned in `setup_exception_handler`, points to a
        // `Sync` handler, and the caller guarantees it remains valid without concurrent `&mut`
        // aliasing during exception dispatch.
        let handler = unsafe { &*holder.0 };
        // # Safety
        // Invokes the registered handler for `exception_code` while forwarding
        // `internal_handle_exception`'s `exception_pointers` invariant.
        unsafe { handler.handle(exception_code, exception_pointers) };
        return EXCEPTION_CONTINUE_SEARCH;
    }
    log::info!(
        "{:?}: No handler for exception {exception_code}",
        std::process::id()
    );
    let default_ptr = EXCEPTION_HANDLERS[EXCEPTION_HANDLERS_SIZE - 1].load(Ordering::Acquire);
    // # Safety
    // Non-null `default_ptr` was allocated via `Box::into_raw` and published with `Release`
    // ordering in `setup_exception_handler`, remaining valid for `'static`.
    if let Some(holder) = unsafe { default_ptr.as_ref() } {
        // # Safety
        // `holder.0` was validated non-null and aligned in `setup_exception_handler`, points to a
        // `Sync` handler, and the caller guarantees it remains valid without concurrent `&mut`
        // aliasing for the duration of handler invocation.
        let handler = unsafe { &*holder.0 };
        // # Safety
        // Calls the fallback `ExceptionHandler::handle` with the active exception code and the
        // caller-supplied `exception_pointers`.
        unsafe { handler.handle(exception_code, exception_pointers) };
    }
    EXCEPTION_CONTINUE_SEARCH
}

/// Function that is being called whenever an exception arrives (stdcall).
/// # Safety
/// This function is unsafe because it is called by the OS. If non-null, `exception_pointers` must
/// be aligned and point to a valid, initialized `EXCEPTION_POINTERS` for the callback's duration.
pub unsafe extern "system" fn handle_exception(
    exception_pointers: *mut EXCEPTION_POINTERS,
) -> c_long {
    std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        if exception_pointers.is_null() || !exception_pointers.is_aligned() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // # Safety
        // `exception_pointers` was checked non-null and aligned above, and the OS VEH dispatcher
        // (or caller) guarantees it points to an initialized `EXCEPTION_POINTERS`.
        let ptrs = unsafe { &*exception_pointers };
        if ptrs.ExceptionRecord.is_null() || !ptrs.ExceptionRecord.is_aligned() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // # Safety
        // `ExceptionRecord` was checked non-null and aligned above, and a valid
        // `EXCEPTION_POINTERS` from the OS (or caller) references an initialized `EXCEPTION_RECORD`.
        let record = unsafe { &*ptrs.ExceptionRecord };
        let exception_code = From::from(record.ExceptionCode.0);
        log::info!("Received exception; code: {exception_code}");
        // # Safety
        // `exception_pointers` was validated above and `EXCEPTION_HANDLERS` entries satisfy
        // `setup_exception_handler`'s validity and non-aliasing invariants.
        unsafe { internal_handle_exception(exception_code, exception_pointers) }
    }))
    .unwrap_or(EXCEPTION_CONTINUE_SEARCH)
}

/// C signal handler pointer type (using `*const c_void` because sentinel `SIG_IGN = 1` is not a valid `fn`).
pub type NativeSignalHandlerType = *const c_void;

/// Return `SIG_IGN` (`1` cast to [`NativeSignalHandlerType`]).
/// Check `https://github.com/ziglang/zig/blob/956f53beb09c07925970453d4c178c6feb53ba70/lib/libc/include/any-windows-any/signal.h#L51`
/// # Safety
/// Passing the returned sentinel to `signal` instructs the C runtime to ignore the signal.
#[must_use]
pub const unsafe fn sig_ign() -> NativeSignalHandlerType {
    1_usize as NativeSignalHandlerType
}

// # Safety
// `signal` matches the C runtime (`msvcrt`/`ucrt`) `void (*signal(int, void (*)(int)))(int)` ABI,
// using `*const c_void` to represent both function pointers and sentinels like `SIG_IGN`.
unsafe extern "C" {
    pub fn signal(signum: i32, func: NativeSignalHandlerType) -> *const c_void;
}

/// # Safety
/// Must only be invoked as a C runtime signal callback after handlers are registered via
/// [`setup_exception_handler`].
unsafe extern "C" fn handle_signal(_signum: i32) {
    // # Safety
    // `EXCEPTION_RECORD` is a plain C struct valid when zero-initialized, `ptrs` references the
    // live stack `record` with a null `ContextRecord` (allowed on CRT signal paths), and
    // `internal_handle_exception` dispatches to the registered `'static` handler.
    if std::panic::catch_unwind(|| unsafe {
        let mut record: EXCEPTION_RECORD = mem::zeroed();
        record.ExceptionCode = NTSTATUS(STATUS_ASSERTION_FAILURE);
        let mut ptrs = EXCEPTION_POINTERS {
            ExceptionRecord: &raw mut record,
            ContextRecord: ptr::null_mut(),
        };
        internal_handle_exception(ExceptionCode::AssertionFailure, &raw mut ptrs)
    })
    .is_err()
    {
        log::error!("Signal handler panicked while handling SIGABRT");
    }
}

/// Setup Win32 exception handlers in a somewhat rusty way.
///
/// # Safety
/// `handler` must be non-null, properly aligned, and point to a valid, initialized `T` at a
/// stable address for as long as the handler remains installed and until any in-flight invocation
/// has returned, with no concurrent `&mut T` or non-atomic mutation while installed.
/// `ExceptionHandler::handle` may be invoked concurrently from any thread.
#[cfg(feature = "alloc")]
pub unsafe fn setup_exception_handler<T: 'static + ExceptionHandler>(
    handler: *const T,
) -> Result<(), Error> {
    if handler.is_null() || !handler.is_aligned() {
        return Err(Error::illegal_argument(
            "Exception handler pointer must be non-null and properly aligned",
        ));
    }
    // # Safety
    // `handler` was checked non-null and aligned above, and the caller guarantees it points to a
    // valid, unaliased `T`.
    let exceptions = unsafe { (*handler).exceptions() };
    let mut catch_assertions = false;
    for &exception_code in &exceptions {
        if exception_code == ExceptionCode::AssertionFailure {
            catch_assertions = true;
        }
        if !EXCEPTION_CODES_MAPPING.contains(&exception_code) {
            return Err(Error::illegal_argument(format!(
                "Unmapped exception code: {exception_code}"
            )));
        }
    }

    let shared_holder = Box::into_raw(Box::new(HandlerHolder(
        handler as *const dyn ExceptionHandler,
    )));
    for exception_code in exceptions {
        let index = EXCEPTION_CODES_MAPPING
            .iter()
            .position(|x| *x == exception_code)
            .unwrap();
        EXCEPTION_HANDLERS[index].store(shared_holder, Ordering::Release);
    }
    EXCEPTION_HANDLERS[EXCEPTION_HANDLERS_SIZE - 1].store(shared_holder, Ordering::Release);
    if catch_assertions {
        // # Safety
        // `handle_signal` is an `extern "C" fn(i32)` matching the C runtime `SIGABRT` callback ABI.
        unsafe {
            signal(
                SIGABRT,
                handle_signal as *const () as NativeSignalHandlerType,
            );
        }
    }
    // SetUnhandledFilter does not work with frida since the stack is changed and exception handler is lost with Stalker enabled.
    // See https://github.com/AFLplusplus/LibAFL/pull/403
    let mut installed = VEH_INSTALLED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !*installed {
        // # Safety
        // `handle_exception` matches Win32 `PVECTORED_EXCEPTION_HANDLER` (`extern "system"`), and
        // `EXCEPTION_HANDLERS` entries were published with `Release` stores above.
        let handle = unsafe { AddVectoredExceptionHandler(0, Some(handle_exception)) };
        if handle.is_null() {
            return Err(Error::unknown("AddVectoredExceptionHandler failed"));
        }
        *installed = true;
    }
    Ok(())
}

#[cfg(feature = "std")]
pub trait CtrlHandler: Send {
    /// Handle an exception
    fn handle(&mut self, ctrl_type: u32) -> bool;
}

#[cfg(feature = "std")]
struct CtrlHandlerPtr(NonNull<dyn CtrlHandler>);

#[cfg(feature = "std")]
// # Safety
// `CtrlHandler: Send`, access to `CtrlHandlerPtr` is serialized by `CTRL_HANDLER`'s `Mutex`, and
// `setup_ctrl_handler` requires the `'static` pointee to remain valid and unaliased while
// installed.
unsafe impl Send for CtrlHandlerPtr {}

/// Keep track of which handler is registered for Ctrl-C events.
#[cfg(feature = "std")]
static CTRL_HANDLER: Mutex<Option<CtrlHandlerPtr>> = Mutex::new(None);

/// Set `ConsoleCtrlHandler` to catch Ctrl-C
///
/// # Safety
/// `handler` must be non-null, properly aligned, and point to a valid, initialized `T` at a
/// stable address for as long as the handler remains installed and until any in-flight invocation
/// has returned, with no concurrent `&T` or `&mut T` aliasing while installed. Windows invokes
/// `SetConsoleCtrlHandler` callbacks on a newly created OS thread (serialized here by a mutex).
#[cfg(feature = "std")]
pub unsafe fn setup_ctrl_handler<T: 'static + CtrlHandler>(handler: *mut T) -> Result<(), Error> {
    let Some(handler_nn) = NonNull::new(handler) else {
        return Err(Error::illegal_argument(
            "Ctrl handler pointer must be non-null and properly aligned",
        ));
    };
    if !handler.is_aligned() {
        return Err(Error::illegal_argument(
            "Ctrl handler pointer must be non-null and properly aligned",
        ));
    }
    let mut slot = CTRL_HANDLER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let was_none = slot.is_none();
    *slot = Some(CtrlHandlerPtr(handler_nn as NonNull<dyn CtrlHandler>));

    // # Safety
    // `ctrl_handler` matches the Win32 `PHANDLER_ROUTINE` (`extern "system"`) callback ABI and
    // synchronizes handler access through the `CTRL_HANDLER` `Mutex`.
    if was_none && let Err(err) = unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), true) } {
        *slot = None;
        log::info!("SetConsoleCtrlHandler failed");
        return Err(Error::from(err));
    }
    Ok(())
}

/// # Safety
/// Must only be invoked by the OS console control dispatcher (or caller upholding the Win32
/// `PHANDLER_ROUTINE` contract) while any stored `CTRL_HANDLER` pointer satisfies
/// [`setup_ctrl_handler`]'s validity invariant.
#[cfg(feature = "std")]
unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> BOOL {
    std::panic::catch_unwind(|| {
        let guard = CTRL_HANDLER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(CtrlHandlerPtr(mut ptr)) = *guard {
            // # Safety
            // `ptr` is read while holding `CTRL_HANDLER`'s `Mutex`, was validated non-null and
            // aligned in `setup_ctrl_handler`, and points to a valid `'static` handler without
            // concurrent access.
            let ctrl_handler_ref = unsafe { ptr.as_mut() };
            log::info!("{:?}: Handling ctrl {}", std::process::id(), ctrl_type);
            return ctrl_handler_ref.handle(ctrl_type).into();
        }
        false.into()
    })
    .unwrap_or_else(|_| false.into())
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use core::{
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use windows::Win32::{
        Foundation::NTSTATUS,
        System::Diagnostics::Debug::{EXCEPTION_POINTERS, EXCEPTION_RECORD},
    };

    use super::{
        CtrlHandler, EXCEPTION_CONTINUE_SEARCH, ExceptionCode, ExceptionHandler, handle_exception,
        setup_ctrl_handler, setup_exception_handler, sig_ign,
    };

    #[test]
    fn test_windows_exception_validation_and_dispatch() {
        static HITS: AtomicUsize = AtomicUsize::new(0);
        struct TestHandler;
        impl ExceptionHandler for TestHandler {
            /// # Safety
            /// Safe for test dispatch because `TestHandler` is a ZST that only increments an
            /// atomic counter without dereferencing `_ptrs`.
            unsafe fn handle(&self, _code: ExceptionCode, _ptrs: *mut EXCEPTION_POINTERS) {
                HITS.fetch_add(1, Ordering::Relaxed);
            }
            fn exceptions(&self) -> alloc::vec::Vec<ExceptionCode> {
                alloc::vec![ExceptionCode::AccessViolation]
            }
        }
        struct DummyCtrl;
        impl CtrlHandler for DummyCtrl {
            fn handle(&mut self, _ctrl_type: u32) -> bool {
                false
            }
        }

        // # Safety
        // `sig_ign()` is a pure `const` helper returning the `1` sentinel pointer.
        assert_eq!(unsafe { sig_ign() } as usize, 1);
        // # Safety
        // `setup_exception_handler` rejects null pointers upfront before dereferencing `handler`.
        assert!(unsafe { setup_exception_handler::<TestHandler>(ptr::null()) }.is_err());
        // # Safety
        // `setup_ctrl_handler` checks for null pointers upfront before dereferencing `handler`.
        assert!(unsafe { setup_ctrl_handler::<DummyCtrl>(ptr::null_mut()) }.is_err());
        // # Safety
        // `handle_exception` checks `exception_pointers.as_ref()` for null before dereferencing.
        assert_eq!(
            unsafe { handle_exception(ptr::null_mut()) },
            EXCEPTION_CONTINUE_SEARCH
        );

        // # Safety
        // `TestHandler` is a `'static` ZST, so `NonNull::dangling()` is non-null, aligned, and
        // valid without aliasing; `EXCEPTION_RECORD` is a plain C struct valid when zeroed, and
        // `&raw mut ptrs` points to a valid stack `EXCEPTION_POINTERS` referencing `rec`.
        unsafe {
            setup_exception_handler(ptr::NonNull::<TestHandler>::dangling().as_ptr()).unwrap();
            let mut rec: EXCEPTION_RECORD = core::mem::zeroed();
            rec.ExceptionCode = NTSTATUS(ExceptionCode::AccessViolation as i32);
            let mut ptrs = EXCEPTION_POINTERS {
                ExceptionRecord: &raw mut rec,
                ContextRecord: ptr::null_mut(),
            };
            assert_eq!(handle_exception(&raw mut ptrs), EXCEPTION_CONTINUE_SEARCH);
        }
        assert_eq!(HITS.load(Ordering::Relaxed), 1);
    }
}
