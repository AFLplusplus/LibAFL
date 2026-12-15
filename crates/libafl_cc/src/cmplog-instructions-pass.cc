/*
   american fuzzy lop++ - LLVM CmpLog instrumentation
   --------------------------------------------------

   Written by Andrea Fioraldi <andreafioraldi@gmail.com>

   Copyright 2015, 2016 Google Inc. All rights reserved.
   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

*/

#include <cstdint>
#include <vector>

#include "common-llvm.h"

#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/ScalarEvolution.h"
#include "llvm/Analysis/ScalarEvolutionExpressions.h"
#include "llvm/Pass.h"
#include "llvm/Passes/OptimizationLevel.h"

using namespace llvm;

static cl::opt<bool> CmplogExtended("cmplog_instructions_extended",
                                    cl::desc("Uses extended header"),
                                    cl::init(false), cl::NotHidden);

namespace {

constexpr unsigned kMinCmpBits = 16;
constexpr unsigned kMaxCmpBits = 128;

enum CmpAttr : unsigned {
  kCmpAttrNe = 0,
  kCmpAttrEq = 1,
  kCmpAttrGt = 2,
  kCmpAttrGe = 3,
  kCmpAttrLt = 4,
  kCmpAttrLe = 5,
  kCmpAttrFp = 8,
};

struct CastPlan {
  unsigned cast_size;
  bool     use_hook_n;
};

unsigned normalizeCmpBits(unsigned bits) {
  if (bits % 8) { bits = ((bits / 8) + 1) * 8; }
  return std::min(bits, kMaxCmpBits);
}

CastPlan planHookCast(unsigned max_size, bool extended_mode,
                      bool has_128_hooks) {
  unsigned cast_size = 128;
  if (max_size <= 16) {
    cast_size = 16;
  } else if (max_size <= 32) {
    cast_size = 32;
  } else if (max_size <= 64) {
    cast_size = 64;
  }

  const bool is_native =
      max_size == 16 || max_size == 32 || max_size == 64 || max_size == 128;
  // Extended mode (AflppCmpLogMap) handles non-power-of-two shapes via hookN;
  // standard CmpLogMap expects power-of-two byte sizes (2, 4, 8, 16).
  const bool use_hook_n = extended_mode && has_128_hooks && !is_native;
  if (use_hook_n) { cast_size = 128; }
  return {cast_size, use_hook_n};
}

struct CmpLogInsHooks {
  FunctionCallee hook2;
  FunctionCallee hook4;
  FunctionCallee hook8;
  FunctionCallee hook16;
  FunctionCallee hookN;
  bool           extended = false;
  bool           has_128 = false;

  static CmpLogInsHooks getOrInsert(Module &M, bool extended_mode) {
    LLVMContext &C = M.getContext();
    Type        *VoidTy = Type::getVoidTy(C);
    IntegerType *Int8Ty = IntegerType::getInt8Ty(C);
    IntegerType *Int16Ty = IntegerType::getInt16Ty(C);
    IntegerType *Int32Ty = IntegerType::getInt32Ty(C);
    IntegerType *Int64Ty = IntegerType::getInt64Ty(C);

    CmpLogInsHooks H;
    H.extended = extended_mode;
    H.has_128 = targetSupports128BitCmpLog(M);

    if (extended_mode) {
      H.hook2 = M.getOrInsertFunction("__cmplog_ins_hook2_extended", VoidTy,
                                      Int16Ty, Int16Ty, Int8Ty);
      H.hook4 = M.getOrInsertFunction("__cmplog_ins_hook4_extended", VoidTy,
                                      Int32Ty, Int32Ty, Int8Ty);
      H.hook8 = M.getOrInsertFunction("__cmplog_ins_hook8_extended", VoidTy,
                                      Int64Ty, Int64Ty, Int8Ty);
    } else {
      H.hook2 =
          M.getOrInsertFunction("__cmplog_ins_hook2", VoidTy, Int16Ty, Int16Ty);
      H.hook4 =
          M.getOrInsertFunction("__cmplog_ins_hook4", VoidTy, Int32Ty, Int32Ty);
      H.hook8 =
          M.getOrInsertFunction("__cmplog_ins_hook8", VoidTy, Int64Ty, Int64Ty);
    }

    if (H.has_128) {
      IntegerType *Int128Ty = IntegerType::getInt128Ty(C);
      if (extended_mode) {
        H.hook16 = M.getOrInsertFunction("__cmplog_ins_hook16_extended", VoidTy,
                                         Int128Ty, Int128Ty, Int8Ty);
        H.hookN = M.getOrInsertFunction("__cmplog_ins_hookN_extended", VoidTy,
                                        Int128Ty, Int128Ty, Int8Ty, Int8Ty);
      } else {
        H.hook16 = M.getOrInsertFunction("__cmplog_ins_hook16", VoidTy,
                                         Int128Ty, Int128Ty);
      }
    }
    return H;
  }

  void emitCall(IRBuilder<> &IRB, Value *V0, Value *V1, unsigned max_size,
                CastPlan plan, unsigned attr) const {
    IntegerType            *Int8Ty = IntegerType::getInt8Ty(IRB.getContext());
    SmallVector<Value *, 4> args;
    args.push_back(V0);
    args.push_back(V1);
    if (extended) { args.push_back(ConstantInt::get(Int8Ty, attr)); }
    if (plan.use_hook_n) {
      // libafl_targets __cmplog_ins_hookN* takes byte size (shape + 1).
      args.push_back(ConstantInt::get(Int8Ty, max_size / 8));
    }

    CallInst *CI = nullptr;
    switch (plan.cast_size) {
      case 16:
        CI = IRB.CreateCall(hook2, args);
        break;
      case 32:
        CI = IRB.CreateCall(hook4, args);
        break;
      case 64:
        CI = IRB.CreateCall(hook8, args);
        break;
      case 128:
        CI = IRB.CreateCall(plan.use_hook_n ? hookN : hook16, args);
        break;
      default:
        llvm_unreachable("unexpected CmpLog cast size");
    }
    setNoSanitizeMetadata(CI);
    setAflSkipMetadata(CI);
  }
};

bool isSignedOrderedICmp(CmpInst::Predicate Pred) {
  switch (Pred) {
    case CmpInst::ICMP_SGT:
    case CmpInst::ICMP_SGE:
    case CmpInst::ICMP_SLT:
    case CmpInst::ICMP_SLE:
      return true;
    default:
      return false;
  }
}

// 4-bit AflppCmpLogHeader attribute encoding (bits 0..2 = relation, bit 3 =
// FP).
unsigned encodeAflppCmpAttr(CmpInst::Predicate Pred, bool is_fp) {
  unsigned attr = kCmpAttrNe;
  switch (Pred) {
    case CmpInst::ICMP_NE:
    case CmpInst::FCMP_UNE:
    case CmpInst::FCMP_ONE:
      attr = kCmpAttrNe;
      break;
    case CmpInst::ICMP_EQ:
    case CmpInst::FCMP_UEQ:
    case CmpInst::FCMP_OEQ:
      attr = kCmpAttrEq;
      break;
    case CmpInst::ICMP_UGT:
    case CmpInst::ICMP_SGT:
    case CmpInst::FCMP_OGT:
    case CmpInst::FCMP_UGT:
      attr = kCmpAttrGt;
      break;
    case CmpInst::ICMP_UGE:
    case CmpInst::ICMP_SGE:
    case CmpInst::FCMP_OGE:
    case CmpInst::FCMP_UGE:
      attr = kCmpAttrGe;
      break;
    case CmpInst::ICMP_ULT:
    case CmpInst::ICMP_SLT:
    case CmpInst::FCMP_OLT:
    case CmpInst::FCMP_ULT:
      attr = kCmpAttrLt;
      break;
    case CmpInst::ICMP_ULE:
    case CmpInst::ICMP_SLE:
    case CmpInst::FCMP_OLE:
    case CmpInst::FCMP_ULE:
      attr = kCmpAttrLe;
      break;
    default:
      attr = kCmpAttrNe;
      break;
  }
  return is_fp ? (attr | kCmpAttrFp) : attr;
}

const SCEVAddRecExpr *getAffineLoopAddRec(const SCEV *Expr, const Loop *L) {
  while (Expr) {
    if (const auto *AR = dyn_cast<SCEVAddRecExpr>(Expr)) {
      return (AR->getLoop() == L && AR->isAffine()) ? AR : nullptr;
    }
    if (const auto *Cast = dyn_cast<SCEVCastExpr>(Expr)) {
      Expr = Cast->getOperand();
      continue;
    }
    break;
  }
  return nullptr;
}

bool matchesConstInductionBound(Value *IVCandidate, Value *BoundCandidate,
                                const Loop *L, ScalarEvolution &SE) {
  // Only skip compares against compile-time constant trip counts; dynamic
  // starts or bounds (e.g. `i = hdr->off; i < 64` or `i < hdr->count`) may
  // depend on fuzz input and stay hooked.
  if (!isa<SCEVConstant>(SE.getSCEV(BoundCandidate))) { return false; }
  const auto *AddRec = getAffineLoopAddRec(SE.getSCEV(IVCandidate), L);
  if (!AddRec || !isa<SCEVConstant>(AddRec->getStart())) { return false; }
  const auto *Step = dyn_cast<SCEVConstant>(AddRec->getStepRecurrence(SE));
  return Step != nullptr && !Step->getAPInt().isZero();
}

// Skip only canonical constant-trip-count loop-induction compares. Never skip
// based on block position alone (after loop rotation, header/latch blocks can
// hold data compares such as `if (p[i] == MAGIC)` or `while (rd() != MAGIC)`).
bool isCanonicalConstLoopCondition(CmpInst *Cmp, BranchInst *BR, LoopInfo &LI,
                                   ScalarEvolution &SE) {
  if (!Cmp->isIntPredicate() || !BR->isConditional()) { return false; }
  BasicBlock *BranchBB = BR->getParent();
  for (Loop *L = LI.getLoopFor(BranchBB); L; L = L->getParentLoop()) {
    if (!L->isLoopExiting(BranchBB)) { continue; }
    if (matchesConstInductionBound(Cmp->getOperand(0), Cmp->getOperand(1), L,
                                   SE) ||
        matchesConstInductionBound(Cmp->getOperand(1), Cmp->getOperand(0), L,
                                   SE)) {
      return true;
    }
  }
  return false;
}

class CmpLogInstructions : public PassInfoMixin<CmpLogInstructions> {
 public:
  CmpLogInstructions() = default;

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM);

 private:
  bool hookInstrs(Module &M, FunctionAnalysisManager &FAM);
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "CmpLogInstructions", "v0.1",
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
              MPM.addPass(CmpLogInstructions());
            });
          }};
}

bool CmpLogInstructions::hookInstrs(Module &M, FunctionAnalysisManager &FAM) {
  std::vector<CmpInst *>    icomps;
  std::vector<SwitchInst *> switches;
  LLVMContext              &C = M.getContext();

  for (auto &F : M) {
    if (isIgnoreFunction(&F) || F.empty()) { continue; }

    LoopInfo        *LI = nullptr;
    ScalarEvolution *SE = nullptr;

    for (auto &BB : F) {
      for (auto &IN : BB) {
        if (auto *cmpInst = dyn_cast<CmpInst>(&IN)) {
          if (hasCmpLogSkipMetadata(cmpInst)) { continue; }
          if (cmpInst->hasOneUse()) {
            if (auto *BR = dyn_cast<BranchInst>(cmpInst->user_back())) {
              if (!LI) { LI = &FAM.getResult<LoopAnalysis>(F); }
              if (LI->getLoopFor(&BB)) {
                if (!SE) { SE = &FAM.getResult<ScalarEvolutionAnalysis>(F); }
                if (isCanonicalConstLoopCondition(cmpInst, BR, *LI, *SE)) {
                  continue;
                }
              }
            }
          }
          icomps.push_back(cmpInst);
        }
      }

      if (auto *switchInst = dyn_cast_or_null<SwitchInst>(BB.getTerminator())) {
        if (!hasCmpLogSkipMetadata(switchInst) &&
            switchInst->getNumCases() > 1) {
          switches.push_back(switchInst);
        }
      }
    }
  }

  if (icomps.empty() && switches.empty()) { return false; }

  const CmpLogInsHooks Hooks = CmpLogInsHooks::getOrInsert(M, CmplogExtended);
  bool                 modified = false;

  for (auto *cmpInst : icomps) {
    Value *op0_saved = cmpInst->getOperand(0);
    Value *op1_saved = cmpInst->getOperand(1);
    Type  *ty0 = op0_saved->getType();
    Type  *ty1 = op1_saved->getType();

    unsigned max_size = 0;
    unsigned vector_cnt = 0;
    bool     is_fp = false;

    if (cmpInst->getOpcode() == Instruction::FCmp) {
      if (ty0->isVectorTy()) { continue; }
      if (ty0->isHalfTy() || ty0->isBFloatTy()) {
        max_size = 16;
      } else if (ty0->isFloatTy()) {
        max_size = 32;
      } else if (ty0->isDoubleTy()) {
        max_size = 64;
      } else if (ty0->isX86_FP80Ty()) {
        max_size = 80;
      } else if (ty0->isFP128Ty() || ty0->isPPC_FP128Ty()) {
        max_size = 128;
      }
      is_fp = true;
    } else {
      if (auto *tt = dyn_cast<VectorType>(ty0)) {
        vector_cnt = tt->getElementCount().getKnownMinValue();
        ty1 = ty0 = tt->getElementType();
      }
      auto *intTyOp0 = dyn_cast<IntegerType>(ty0);
      auto *intTyOp1 = dyn_cast<IntegerType>(ty1);
      if (intTyOp0 && intTyOp1) {
        max_size = std::max(intTyOp0->getBitWidth(), intTyOp1->getBitWidth());
      }
    }

    if (max_size < kMinCmpBits) { continue; }
    max_size = normalizeCmpBits(max_size);

    CastPlan plan = planHookCast(max_size, Hooks.extended, Hooks.has_128);
    if (plan.cast_size == 128 && !Hooks.has_128) { continue; }

    // Keep hook calls in the existing basic block so Clang's downstream
    // SanitizerCoveragePass sees an unchanged CFG.
    IRBuilder<>    IRB(cmpInst);
    const unsigned attr = encodeAflppCmpAttr(cmpInst->getPredicate(), is_fp);
    // Preserve sign when widening signed ordered non-power-of-two compares.
    const bool sign_extend =
        !is_fp && isSignedOrderedICmp(cmpInst->getPredicate());
    IntegerType   *CastTy = IntegerType::get(C, plan.cast_size);
    const unsigned elem_bits0 = ty0->getPrimitiveSizeInBits();
    const unsigned elem_bits1 = ty1->getPrimitiveSizeInBits();
    uint64_t       cur = 0;
    uint64_t       last_val0 = 0;
    uint64_t       last_val1 = 0;
    bool           emitted = false;

    for (;;) {
      Value *op0 = op0_saved;
      Value *op1 = op1_saved;
      bool   skip = false;

      if (vector_cnt) {
        op0 = IRB.CreateExtractElement(op0_saved, cur);
        op1 = IRB.CreateExtractElement(op1_saved, cur);
        if (auto *i0 = dyn_cast<ConstantInt>(op0)) {
          if (i0->getValue().getActiveBits() <= 64) {
            uint64_t cur_val = i0->getZExtValue();
            if (last_val0 && last_val0 == cur_val) { skip = true; }
            last_val0 = cur_val;
          }
        }
        if (auto *i1 = dyn_cast<ConstantInt>(op1)) {
          if (i1->getValue().getActiveBits() <= 64) {
            uint64_t cur_val = i1->getZExtValue();
            if (last_val1 && last_val1 == cur_val) { skip = true; }
            last_val1 = cur_val;
          }
        }
      }

      if (!skip) {
        Value *op0_i = IRB.CreateBitCast(op0, IntegerType::get(C, elem_bits0));
        Value *V0 = IRB.CreateIntCast(op0_i, CastTy, sign_extend);
        Value *op1_i = IRB.CreateBitCast(op1, IntegerType::get(C, elem_bits1));
        Value *V1 = IRB.CreateIntCast(op1_i, CastTy, sign_extend);
        Hooks.emitCall(IRB, V0, V1, max_size, plan, attr);
        emitted = true;
      }

      ++cur;
      if (cur >= vector_cnt) { break; }
    }

    if (emitted) {
      setCmpLogSkipMetadata(cmpInst);
      modified = true;
    }
  }

  for (auto *SI : switches) {
    Value   *Val = SI->getCondition();
    unsigned orig_size = Val->getType()->getIntegerBitWidth();
    if (orig_size < kMinCmpBits) { continue; }

    unsigned max_size = normalizeCmpBits(orig_size);

    CastPlan plan = planHookCast(max_size, Hooks.extended, Hooks.has_128);
    if (plan.cast_size == 128 && !Hooks.has_128) { continue; }

    const bool   do_cast = (plan.cast_size != orig_size);
    IRBuilder<>  IRB(SI);
    IntegerType *CastTy = IntegerType::get(C, plan.cast_size);
    Value *CompareTo = do_cast ? IRB.CreateIntCast(Val, CastTy, false) : Val;

    bool emitted = false;
    for (auto &Case : SI->cases()) {
      ConstantInt *cint = Case.getCaseValue();
      Value *CaseVal = do_cast ? IRB.CreateIntCast(cint, CastTy, false) : cint;
      Hooks.emitCall(IRB, CompareTo, CaseVal, max_size, plan, kCmpAttrEq);
      emitted = true;
    }

    if (emitted) {
      setCmpLogSkipMetadata(SI);
      modified = true;
    }
  }

  return modified;
}

PreservedAnalyses CmpLogInstructions::run(Module                &M,
                                          ModuleAnalysisManager &MAM) {
  auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
  bool  modified = hookInstrs(M, FAM);

#ifndef NDEBUG
  if (verifyModule(M, &errs())) {
    report_fatal_error("CmpLogInstructions produced invalid LLVM IR");
  }
#endif

  if (!modified) { return PreservedAnalyses::all(); }
  auto PA = PreservedAnalyses::none();
  PA.preserveSet<CFGAnalyses>();
  return PA;
}
