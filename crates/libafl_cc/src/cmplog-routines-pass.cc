/*
   american fuzzy lop++ - LLVM CmpLog routine instrumentation
   ----------------------------------------------------------

   Written by Andrea Fioraldi <andreafioraldi@gmail.com>

   Copyright 2015, 2016 Google Inc. All rights reserved.
   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

*/

#include <vector>

#include "llvm/ADT/StringSwitch.h"
#include "llvm/IR/Intrinsics.h"

#include "common-llvm.h"

using namespace llvm;

static cl::opt<bool> CmplogExtended("cmplog_routines_extended",
                                    cl::desc("Uses extended header"),
                                    cl::init(false), cl::NotHidden);

namespace {

enum class HookKind {
  None,
  PtrPair,
  MemcmpN,
  Strcmp,
  Strstr,
  Strncmp,
  Strnstr,
  GStrstrLen,
  Memmem,
  GccStdStd,
  GccStdC,
  GccCStd,
  LlvmStdStd,
  LlvmStdC,
  LlvmCStd,
};

struct HookSite {
  CallBase *call;
  HookKind  kind;
};

HookKind classifyStdStringCompare(StringRef Name, FunctionType *FT,
                                  PointerType *PtrTy) {
  if (FT->getNumParams() < 2 || FT->getParamType(0) != PtrTy ||
      FT->getParamType(1) != PtrTy) {
    return HookKind::None;
  }
  // Strip LLVM's Mach-O literal-symbol escape prefix (emitted for asm("...")).
  Name = Name.ltrim('\x01');

  // libstdc++ (GCC <=10 __is_char, GCC 11+ _ZSteq, and basic_string::compare).
  if (Name.contains("St7__cxx1112basic_string")) {
    if (Name.contains("__is_charIT_EE7__value") &&
        Name.contains("St7__cxx1112basic_stringIS2_St11char_traits")) {
      return HookKind::GccStdStd;
    }
    if (Name.contains("7compareEPK")) { return HookKind::GccStdC; }
    if (Name.contains("7compareERKS")) { return HookKind::GccStdStd; }
    if (aflStartsWith(Name, "_ZSteqIcSt11char_traitsIcESaIcEEb")) {
      size_t bsPos = Name.find("12basic_string");
      size_t pkPos = Name.find("PK");
      if (pkPos == StringRef::npos) { return HookKind::GccStdStd; }
      return (pkPos < bsPos) ? HookKind::GccCStd : HookKind::GccStdC;
    }
  }

  // libc++ (supports both pre-15 `_ZNSt3__1eqI` and ABI-tagged
  // `_ZNSt3__1eqB*I`).
  if (aflStartsWith(Name, "_ZNSt3__1eq") && Name.contains("12basic_stringI") &&
      Name.contains("11char_traits")) {
    size_t bsPos = Name.find("12basic_stringI");
    size_t pkPos = Name.find("PK");
    if (pkPos == StringRef::npos) { return HookKind::LlvmStdStd; }
    return (pkPos < bsPos) ? HookKind::LlvmCStd : HookKind::LlvmStdC;
  }

  return HookKind::None;
}

HookKind classifyCall(CallBase *call, Function *Callee, PointerType *PtrTy) {
  FunctionType *FT = Callee->getFunctionType();
  StringRef     Name = Callee->getName();

  if (HookKind stdStr = classifyStdStringCompare(Name, FT, PtrTy);
      stdStr != HookKind::None) {
    return stdStr;
  }

  HookKind Named =
      StringSwitch<HookKind>(Name)
          .Cases("memcmp", "bcmp", "CRYPTO_memcmp", "OPENSSL_memcmp",
                 "memcmp_const_time", "memcmpct", HookKind::MemcmpN)
          .Cases("strcmp", "xmlStrcmp", "xmlStrEqual", "g_strcmp0",
                 "curl_strequal", "strcsequal", "g_str_has_prefix",
                 "g_str_has_suffix", HookKind::Strcmp)
          .Cases("strcasecmp", "stricmp", "_stricmp", "ap_cstr_casecmp",
                 "apr_cstr_casecmp", "OPENSSL_strcasecmp", "xmlStrcasecmp",
                 HookKind::Strcmp)
          .Cases("g_strcasecmp", "g_ascii_strcasecmp", "Curl_strcasecompare",
                 "Curl_safe_strcasecompare", "cmsstrcasecmp", "sqlite3_stricmp",
                 "sqlite3StrICmp", HookKind::Strcmp)
          .Cases("strncmp", "xmlStrncmp", "curl_strnequal", HookKind::Strncmp)
          .Cases("strncasecmp", "strnicmp", "_strnicmp", "ap_cstr_casecmpn",
                 "apr_cstr_casecmpn", "OPENSSL_strncasecmp", HookKind::Strncmp)
          .Cases("xmlStrncasecmp", "g_ascii_strncasecmp",
                 "Curl_strncasecompare", "g_strncasecmp", "sqlite3_strnicmp",
                 HookKind::Strncmp)
          .Cases("strstr", "xmlStrstr", "strcasestr", "ap_strcasestr",
                 "xmlStrcasestr", HookKind::Strstr)
          .Case("g_strstr_len", HookKind::GStrstrLen)
          .Case("memmem", HookKind::Memmem)
          .Case("strnstr", HookKind::Strnstr)
          .Default(HookKind::None);

  switch (Named) {
    case HookKind::MemcmpN:
      if (FT->getNumParams() == 3 && FT->getReturnType()->isIntegerTy(32) &&
          FT->getParamType(0) == PtrTy && FT->getParamType(1) == PtrTy &&
          FT->getParamType(2)->isIntegerTy()) {
        return HookKind::MemcmpN;
      }
      break;
    case HookKind::Strcmp:
    case HookKind::Strstr: {
      bool retOk = (Named == HookKind::Strstr)
                       ? FT->getReturnType()->isPointerTy()
                       : FT->getReturnType()->isIntegerTy(32);
      if (FT->getNumParams() == 2 && retOk && FT->getParamType(0) == PtrTy &&
          FT->getParamType(1) == PtrTy) {
        return Named;
      }
      break;
    }
    case HookKind::Strncmp:
    case HookKind::Strnstr: {
      bool retOk = (Named == HookKind::Strnstr)
                       ? FT->getReturnType()->isPointerTy()
                       : FT->getReturnType()->isIntegerTy(32);
      if (FT->getNumParams() == 3 && retOk && FT->getParamType(0) == PtrTy &&
          FT->getParamType(1) == PtrTy && FT->getParamType(2)->isIntegerTy()) {
        return Named;
      }
      break;
    }
    case HookKind::GStrstrLen:
      if (FT->getNumParams() == 3 && FT->getReturnType()->isPointerTy() &&
          FT->getParamType(0) == PtrTy && FT->getParamType(1)->isIntegerTy() &&
          FT->getParamType(2) == PtrTy) {
        return HookKind::GStrstrLen;
      }
      break;
    case HookKind::Memmem:
      if (FT->getNumParams() == 4 && FT->getReturnType()->isPointerTy() &&
          FT->getParamType(0) == PtrTy && FT->getParamType(1)->isIntegerTy() &&
          FT->getParamType(2) == PtrTy && FT->getParamType(3)->isIntegerTy()) {
        return HookKind::Memmem;
      }
      break;
    default:
      break;
  }

  // Generic heuristic for user comparison routines returning non-void with two
  // AS0 pointer args (and optional 32/64-bit length third arg).
  if (FT->getNumParams() >= 2 && !FT->getReturnType()->isVoidTy() &&
      FT->getParamType(0) == PtrTy && FT->getParamType(1) == PtrTy) {
    if (FT->getNumParams() >= 3 && FT->getParamType(2)->isIntegerTy()) {
      if (auto *intTy =
              dyn_cast<IntegerType>(call->getArgOperand(2)->getType())) {
        unsigned bw = intTy->getBitWidth();
        if (bw == 32 || bw == 64) { return HookKind::MemcmpN; }
      }
    }
    return HookKind::PtrPair;
  }

  return HookKind::None;
}

void emitPtrPairHook(CallBase *call, FunctionCallee hook, unsigned idx0 = 0,
                     unsigned idx1 = 1) {
  IRBuilder<> IRB(call);
  CallInst   *CI = IRB.CreateCall(
      hook, {call->getArgOperand(idx0), call->getArgOperand(idx1)});
  setNoSanitizeMetadata(CI);
  setAflSkipMetadata(CI);
}

void emitPtrPairLenHook(CallBase *call, FunctionCallee hook,
                        IntegerType *int64Ty, unsigned idx0 = 0,
                        unsigned idx1 = 1, unsigned lenIdx = 2,
                        std::optional<unsigned> capLenIdx = std::nullopt) {
  IRBuilder<> IRB(call);
  Value *len = IRB.CreateIntCast(call->getArgOperand(lenIdx), int64Ty, false);
  if (capLenIdx) {
    Value *cap =
        IRB.CreateIntCast(call->getArgOperand(*capLenIdx), int64Ty, false);
    len = IRB.CreateBinaryIntrinsic(Intrinsic::umin, len, cap);
    if (auto *minInst = dyn_cast<Instruction>(len)) {
      setNoSanitizeMetadata(minInst);
      setAflSkipMetadata(minInst);
    }
  }
  CallInst *CI = IRB.CreateCall(
      hook, {call->getArgOperand(idx0), call->getArgOperand(idx1), len});
  setNoSanitizeMetadata(CI);
  setAflSkipMetadata(CI);
}

class CmpLogRoutines : public PassInfoMixin<CmpLogRoutines> {
 public:
  CmpLogRoutines() = default;

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &);

 private:
  bool hookRtns(Module &M);
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "CmpLogRoutines", "v0.1",
          [](PassBuilder &PB) {
            PB.registerOptimizerLastEPCallback([](ModulePassManager &MPM,
                                                  OptimizationLevel
#if LLVM_VERSION_MAJOR >= 20
                                                  ,
                                                  ThinOrFullLTOPhase Phase
#endif
                                               ) {
#if LLVM_VERSION_MAJOR >= 20
              if (Phase == ThinOrFullLTOPhase::ThinLTOPostLink ||
                  Phase == ThinOrFullLTOPhase::FullLTOPostLink) {
                return;
              }
#endif
              MPM.addPass(CmpLogRoutines());
            });
          }};
}

bool CmpLogRoutines::hookRtns(Module &M) {
  std::vector<HookSite> sites;
  LLVMContext          &C = M.getContext();
  Type                 *VoidTy = Type::getVoidTy(C);
  IntegerType          *Int64Ty = IntegerType::getInt64Ty(C);
  PointerType          *PtrTy = PointerType::get(C, 0);

  for (auto &F : M) {
    if (isIgnoreFunction(&F) || F.empty()) { continue; }
    for (auto &BB : F) {
      for (auto &IN : BB) {
        auto *call = dyn_cast<CallBase>(&IN);
        if (!call || hasCmpLogSkipMetadata(call)) { continue; }
        Function *Callee = call->getCalledFunction();
        if (!Callee || Callee->isIntrinsic()) { continue; }
        if (call->getCallingConv() != CallingConv::C) { continue; }

        HookKind kind = classifyCall(call, Callee, PtrTy);
        if (kind != HookKind::None) { sites.push_back({call, kind}); }
      }
    }
  }

  if (sites.empty()) { return false; }

  auto getPairHook = [&](const char *stdName, const char *extName) {
    return M.getOrInsertFunction(CmplogExtended ? extName : stdName, VoidTy,
                                 PtrTy, PtrTy);
  };
  auto getLenHook = [&](const char *stdName, const char *extName) {
    return M.getOrInsertFunction(CmplogExtended ? extName : stdName, VoidTy,
                                 PtrTy, PtrTy, Int64Ty);
  };

  FunctionCallee hookPtr =
      getPairHook("__cmplog_rtn_hook", "__cmplog_rtn_hook_extended");
  FunctionCallee hookN =
      getLenHook("__cmplog_rtn_hook_n", "__cmplog_rtn_hook_n_extended");
  FunctionCallee hookStr =
      getPairHook("__cmplog_rtn_hook_str", "__cmplog_rtn_hook_str_extended");
  FunctionCallee hookStrN =
      getLenHook("__cmplog_rtn_hook_strn", "__cmplog_rtn_hook_strn_extended");
  FunctionCallee hookGccStdStd =
      getPairHook("__cmplog_rtn_gcc_stdstring_stdstring",
                  "__cmplog_rtn_gcc_stdstring_stdstring_extended");
  FunctionCallee hookGccStdC =
      getPairHook("__cmplog_rtn_gcc_stdstring_cstring",
                  "__cmplog_rtn_gcc_stdstring_cstring_extended");
  FunctionCallee hookLlvmStdStd =
      getPairHook("__cmplog_rtn_llvm_stdstring_stdstring",
                  "__cmplog_rtn_llvm_stdstring_stdstring_extended");
  FunctionCallee hookLlvmStdC =
      getPairHook("__cmplog_rtn_llvm_stdstring_cstring",
                  "__cmplog_rtn_llvm_stdstring_cstring_extended");

  // Keep hook calls in the existing basic block so Clang's downstream
  // SanitizerCoveragePass sees an unchanged CFG.
  for (const auto &site : sites) {
    switch (site.kind) {
      case HookKind::PtrPair:
        emitPtrPairHook(site.call, hookPtr);
        break;
      case HookKind::MemcmpN:
        emitPtrPairLenHook(site.call, hookN, Int64Ty);
        break;
      case HookKind::Strcmp:
      case HookKind::Strstr:
        emitPtrPairHook(site.call, hookStr);
        break;
      case HookKind::Strncmp:
      case HookKind::Strnstr:
        emitPtrPairLenHook(site.call, hookStrN, Int64Ty);
        break;
      case HookKind::GStrstrLen:
        // g_strstr_len(haystack, haystack_len, needle): haystack may not be
        // NUL-terminated, so pass haystack_len via hook_strn. Negative values
        // (e.g. -1 for NUL-terminated) zero-extend and are clamped to
        // CMPLOG_RTN_LEN (stopping at NUL) by the runtime.
        emitPtrPairLenHook(site.call, hookStrN, Int64Ty, 0, 2, 1);
        break;
      case HookKind::Memmem:
        // memmem(haystack, haystack_len, needle, needle_len): clamp to the
        // shorter length so we do not log bytes past a shorter haystack.
        emitPtrPairLenHook(site.call, hookN, Int64Ty, 0, 2, 3, 1);
        break;
      case HookKind::GccStdStd:
        emitPtrPairHook(site.call, hookGccStdStd);
        break;
      case HookKind::GccStdC:
        emitPtrPairHook(site.call, hookGccStdC);
        break;
      case HookKind::GccCStd:
        emitPtrPairHook(site.call, hookGccStdC, 1, 0);
        break;
      case HookKind::LlvmStdStd:
        emitPtrPairHook(site.call, hookLlvmStdStd);
        break;
      case HookKind::LlvmStdC:
        emitPtrPairHook(site.call, hookLlvmStdC);
        break;
      case HookKind::LlvmCStd:
        emitPtrPairHook(site.call, hookLlvmStdC, 1, 0);
        break;
      case HookKind::None:
        break;
    }
    setCmpLogSkipMetadata(site.call);
  }

  return true;
}

PreservedAnalyses CmpLogRoutines::run(Module &M, ModuleAnalysisManager &) {
  bool modified = hookRtns(M);

#ifndef NDEBUG
  if (verifyModule(M, &errs())) {
    report_fatal_error("CmpLogRoutines produced invalid LLVM IR");
  }
#endif

  if (!modified) { return PreservedAnalyses::all(); }
  auto PA = PreservedAnalyses::none();
  PA.preserveSet<CFGAnalyses>();
  return PA;
}
