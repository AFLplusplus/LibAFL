/*
   LibAFL - Autotokens LLVM pass
   --------------------------------------------------

   Written by Dongjia Zhang <toka@aflplus.plus>
   Based on AFL++'s afl-llvm-dict2file.so.cc by Marc Heuse <mh@mh-sec.de>

   Copyright 2019-2024 AFLplusplus Project. All rights reserved.
   Modifications Copyright 2022-2026 The LibAFL Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

*/

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
  #include <unistd.h>
#else
  #include <io.h>
  #include <sys/stat.h>
#endif

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/Path.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include "common-llvm.h"

#ifndef O_DSYNC
  #define O_DSYNC O_SYNC
#endif

using namespace llvm;

namespace {

constexpr size_t kMaxAutoExtra = 32;
constexpr size_t kMaxAutoExtras = 4096 * 8;
constexpr size_t kMaxSectionBytes = 0xfffff0;

enum class RoutineKind {
  None,
  Memcmp,
  Strcmp,
  Strcasecmp,
  Strncmp,
  Strncasecmp,
  Strstr,
  GStrstrLen,
  Strnstr,
  Memmem,
  StdString,
};

RoutineKind classifyRoutine(StringRef Name, FunctionType *FT,
                            PointerType *PtrTy) {
  RoutineKind Kind =
      StringSwitch<RoutineKind>(Name)
          .Cases("memcmp", "bcmp", "CRYPTO_memcmp", "OPENSSL_memcmp",
                 "memcmp_const_time", "memcmpct", RoutineKind::Memcmp)
          .Cases("strcmp", "xmlStrcmp", "xmlStrEqual", "g_strcmp0",
                 "curl_strequal", "strcsequal", "g_str_has_prefix",
                 "g_str_has_suffix", RoutineKind::Strcmp)
          .Cases("strcasecmp", "stricmp", "_stricmp", "ap_cstr_casecmp",
                 "apr_cstr_casecmp", "OPENSSL_strcasecmp", "xmlStrcasecmp",
                 RoutineKind::Strcasecmp)
          .Cases("g_strcasecmp", "g_ascii_strcasecmp", "Curl_strcasecompare",
                 "Curl_safe_strcasecompare", "cmsstrcasecmp", "sqlite3_stricmp",
                 "sqlite3StrICmp", RoutineKind::Strcasecmp)
          .Cases("strncmp", "xmlStrncmp", "curl_strnequal",
                 RoutineKind::Strncmp)
          .Cases("strncasecmp", "strnicmp", "_strnicmp", "ap_cstr_casecmpn",
                 "apr_cstr_casecmpn", "OPENSSL_strncasecmp",
                 RoutineKind::Strncasecmp)
          .Cases("xmlStrncasecmp", "g_ascii_strncasecmp",
                 "Curl_strncasecompare", "g_strncasecmp", "sqlite3_strnicmp",
                 RoutineKind::Strncasecmp)
          .Cases("strstr", "strcasestr", "ap_strcasestr", "xmlStrstr",
                 "xmlStrcasestr", RoutineKind::Strstr)
          .Case("g_strstr_len", RoutineKind::GStrstrLen)
          .Case("strnstr", RoutineKind::Strnstr)
          .Case("memmem", RoutineKind::Memmem)
          .Default(RoutineKind::None);

  if (Kind == RoutineKind::None && Name.contains("basic_string") &&
      (Name.contains("compare") || Name.contains("find"))) {
    Kind = RoutineKind::StdString;
  }

  const unsigned N = FT->getNumParams();
  auto isPtr = [&](unsigned i) { return FT->getParamType(i)->isPointerTy(); };
  auto isInt = [&](unsigned i) { return FT->getParamType(i)->isIntegerTy(); };
  auto isP0 = [&](unsigned i) { return FT->getParamType(i) == PtrTy; };
  const bool retI32 = FT->getReturnType()->isIntegerTy(32);
  const bool retPtr = FT->getReturnType()->isPointerTy();

  bool ok = false;
  switch (Kind) {
    case RoutineKind::Strcmp:
    case RoutineKind::Strcasecmp:
      ok = N == 2 && retI32 && isP0(0) && isP0(1);
      break;
    case RoutineKind::Memcmp:
      ok = N == 3 && retI32 && isPtr(0) && isPtr(1) && isInt(2);
      break;
    case RoutineKind::Strncmp:
    case RoutineKind::Strncasecmp:
      ok = N == 3 && retI32 && isP0(0) && isP0(1) && isInt(2);
      break;
    case RoutineKind::Strstr:
      ok = N == 2 && isPtr(0) && isPtr(1);
      break;
    case RoutineKind::GStrstrLen:
      ok = N == 3 && retPtr && isPtr(0) && isInt(1) && isPtr(2);
      break;
    case RoutineKind::Strnstr:
      ok = N == 3 && retPtr && isPtr(0) && isPtr(1) && isInt(2);
      break;
    case RoutineKind::Memmem:
      ok = N == 4 && retPtr && isPtr(0) && isInt(1) && isPtr(2) && isInt(3);
      break;
    case RoutineKind::StdString:
      ok = N >= 2 && isPtr(0) && isPtr(1);
      break;
    case RoutineKind::None:
      break;
  }
  return ok ? Kind : RoutineKind::None;
}

Value *stripZeroIndexGEPs(Value *V) {
  V = V->stripPointerCasts();
  while (auto *GEP = dyn_cast<GEPOperator>(V)) {
    if (!GEP->hasAllZeroIndices()) { break; }
    V = GEP->getPointerOperand()->stripPointerCasts();
  }
  return V;
}

bool extractGlobalDataArray(Value *V, const DataLayout &DL, std::string &Out) {
  APInt  Offset(DL.getIndexTypeSizeInBits(V->getType()), 0);
  Value *Base = V->stripAndAccumulateConstantOffsets(DL, Offset, true);
  auto  *Var = dyn_cast<GlobalVariable>(Base);
  if (!Var || !Var->isConstant() || !Var->hasDefinitiveInitializer()) {
    return false;
  }
  auto *Array = dyn_cast<ConstantDataArray>(Var->getInitializer());
  if (!Array || Array->getElementByteSize() != 1) { return false; }

  StringRef Raw = Array->getRawDataValues();
  if (Offset.isNegative() || Offset.getZExtValue() >= Raw.size()) {
    return false;
  }
  Out = Raw.drop_front(static_cast<size_t>(Offset.getZExtValue())).str();
  return !Out.empty();
}

bool extractConstantBytes(Value *V, bool AllowConstStr, bool TrimAtNul,
                          const DataLayout                     &DL,
                          const DenseMap<Value *, std::string> &ValueMap,
                          std::string                          &Out) {
  if (!AllowConstStr) { return false; }

  // Check the bool return value because getConstantStringInfo does not clear
  // TmpStr on failure.
  StringRef TmpStr;
  if (getConstantStringInfo(V, TmpStr, TrimAtNul) && !TmpStr.empty()) {
    Out = TmpStr.str();
    return true;
  }

  if (extractGlobalDataArray(V, DL, Out)) { return true; }

  auto It = ValueMap.find(stripZeroIndexGEPs(V));
  if (It != ValueMap.end() && !It->second.empty()) {
    Out = It->second;
    return true;
  }

  return false;
}

void writeAllOrFatal(int fd, const char *data, size_t len) {
  size_t written = 0;
  while (written < len) {
#ifndef _WIN32
    ssize_t n = write(fd, data + written, len - written);
    if (n < 0 && errno == EINTR) { continue; }
#else
    int n =
        _write(fd, data + written, static_cast<unsigned int>(len - written));
#endif
    if (n <= 0) { FATAL("Could not write to the dictionary file"); }
    written += static_cast<size_t>(n);
  }
}

void appendDictLine(std::string &out, const uint8_t *mem, uint32_t len) {
  out.push_back('"');
  bool binary = false;
  char tmp[8];
  for (uint32_t i = 0; i < len; ++i) {
    unsigned char ch = mem[i];
    if (isprint(ch) && ch != '\\' && ch != '"') {
      out.push_back(static_cast<char>(ch));
    } else {
      if (i + 1 != len || ch != 0 || binary || len == 4 || len == 8) {
        snprintf(tmp, sizeof(tmp), "\\x%02x", static_cast<unsigned int>(ch));
        out.append(tmp);
      }
      binary = true;
    }
  }
  out.append("\"\n");
}

void encodeIntTargetOrder(uint64_t val, uint32_t len, bool isLE,
                          uint8_t (&buf)[8]) {
  for (uint32_t i = 0; i < len; ++i) {
    uint32_t shift = 8 * (isLE ? i : (len - 1 - i));
    buf[i] = static_cast<uint8_t>(val >> shift);
  }
}

class AutoTokensPass : public PassInfoMixin<AutoTokensPass> {
 public:
  AutoTokensPass() = default;

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &);
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "AutoTokensPass", "v0.1",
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
              MPM.addPass(AutoTokensPass());
            });
          }};
}

PreservedAnalyses AutoTokensPass::run(Module &M, ModuleAnalysisManager &) {
  DenseMap<Value *, std::string> valueMap;
  std::vector<std::string>       dictionary;
  std::string                    fileBuffer;

  const bool  handleMain = getenv("AFL_LLVM_DICT2FILE_NO_MAIN") == nullptr;
  const char *dictPath = getenv("AFL_LLVM_DICT2FILE");
  const bool  useFile = dictPath != nullptr && sys::path::is_absolute(dictPath);
  const DataLayout &DL = M.getDataLayout();
  const bool        isLE = DL.isLittleEndian();
  PointerType      *PtrTy = PointerType::get(M.getContext(), 0);

  auto emitToken = [&](const uint8_t *data, uint32_t len) {
    if (useFile) {
      appendDictLine(fileBuffer, data, len);
    } else {
      dictionary.emplace_back(reinterpret_cast<const char *>(data), len);
    }
  };

  for (auto &F : M) {
    if (!handleMain && F.getName() == "main") { continue; }
    if (isIgnoreFunction(&F) || F.empty()) { continue; }

    for (auto &BB : F) {
      for (auto &IN : BB) {
        if (IN.getMetadata("afl.skip")) { continue; }

        if (auto *cmpInst = dyn_cast<ICmpInst>(&IN)) {
          auto *ilen = dyn_cast<ConstantInt>(cmpInst->getOperand(1));
          CmpInst::Predicate pred = cmpInst->getPredicate();
          if (!ilen) {
            ilen = dyn_cast<ConstantInt>(cmpInst->getOperand(0));
            pred = cmpInst->getSwappedPredicate();
          }

          if (ilen && ilen->getValue().getActiveBits() <= 64) {
            const unsigned bw = ilen->getBitWidth();
            uint32_t       len = 0;
            if (bw == 32) {
              len = 4;
            } else if (bw == 64) {
              len = 8;
            }

            const uint64_t val = ilen->getZExtValue();
            const uint64_t widthMax =
                (len == 4) ? 0xffffffffULL : 0xffffffffffffffffULL;
            if (len != 0 && val >= 0x10000ULL && val < widthMax) {
              // Two's-complement +1 / -1 is identical for signed and unsigned:
              // GT/LE boundary sits at val + 1, LT/GE boundary sits at val - 1.
              constexpr uint64_t      kLowWordMask = 0xffffULL;
              std::optional<uint64_t> val2;
              switch (pred) {
                case CmpInst::ICMP_SGT:
                case CmpInst::ICMP_SLE:
                case CmpInst::ICMP_UGT:
                case CmpInst::ICMP_ULE:
                  if ((val & kLowWordMask) != 0xfffeULL && val < widthMax) {
                    val2 = val + 1;
                  }
                  break;
                case CmpInst::ICMP_SLT:
                case CmpInst::ICMP_SGE:
                case CmpInst::ICMP_ULT:
                case CmpInst::ICMP_UGE:
                  if ((val & kLowWordMask) != 1 && val > 0) { val2 = val - 1; }
                  break;
                default:
                  break;
              }

              uint8_t bytes[8];
              encodeIntTargetOrder(val, len, isLE, bytes);
              emitToken(bytes, len);
              if (val2) {
                encodeIntTargetOrder(*val2, len, isLE, bytes);
                emitToken(bytes, len);
              }
            }
          }
          continue;
        }

        // Invalidate tracked stack buffers overwritten by non-constant stores.
        if (auto *storeInst = dyn_cast<StoreInst>(&IN)) {
          valueMap.erase(stripZeroIndexGEPs(storeInst->getPointerOperand()));
          continue;
        }

        // Track local stack buffer initializers copied from constant globals.
        if (auto *memInst = dyn_cast<MemIntrinsic>(&IN)) {
          Value *destKey = stripZeroIndexGEPs(memInst->getDest());
          if (auto *transfer = dyn_cast<MemTransferInst>(memInst)) {
            std::string srcStr;
            if (extractConstantBytes(transfer->getSource(), true, false, DL,
                                     valueMap, srcStr)) {
              if (auto *ilen = dyn_cast<ConstantInt>(transfer->getLength())) {
                if (ilen->getValue().getActiveBits() <= 64) {
                  uint64_t copyLen = ilen->getZExtValue();
                  if (srcStr.length() + 1 == copyLen) {
                    srcStr.push_back('\0');
                  } else if (copyLen < srcStr.length()) {
                    srcStr.resize(static_cast<size_t>(copyLen));
                  }
                }
              }
              valueMap[destKey] = std::move(srcStr);
              continue;
            }
          }
          valueMap.erase(destKey);
          continue;
        }

        auto *callBase = dyn_cast<CallBase>(&IN);
        if (!callBase) { continue; }

        Function *Callee = callBase->getCalledFunction();
        if (!Callee || Callee->isIntrinsic()) { continue; }
        if (callBase->getCallingConv() != CallingConv::C) { continue; }

        RoutineKind kind = classifyRoutine(Callee->getName(),
                                           Callee->getFunctionType(), PtrTy);
        if (kind == RoutineKind::None) { continue; }

        const bool isSubstring =
            kind == RoutineKind::Strstr || kind == RoutineKind::GStrstrLen ||
            kind == RoutineKind::Strnstr || kind == RoutineKind::Memmem;
        const bool isBinary = kind == RoutineKind::Memcmp ||
                              kind == RoutineKind::Memmem ||
                              kind == RoutineKind::StdString;
        const bool isCmpString =
            kind == RoutineKind::Strcmp || kind == RoutineKind::Strcasecmp ||
            kind == RoutineKind::Strncmp || kind == RoutineKind::Strncasecmp;

        Value *Str1P = callBase->getArgOperand(0);
        Value *Str2P =
            (kind == RoutineKind::GStrstrLen || kind == RoutineKind::Memmem)
                ? callBase->getArgOperand(2)
                : callBase->getArgOperand(1);

        std::string Str1;
        std::string Str2;
        bool HasStr1 = extractConstantBytes(Str1P, !isSubstring, !isBinary, DL,
                                            valueMap, Str1);
        bool HasStr2 =
            extractConstantBytes(Str2P, true, !isBinary, DL, valueMap, Str2);

        if (!(HasStr1 ^ HasStr2)) { continue; }

        std::string thestring = HasStr1 ? std::move(Str1) : std::move(Str2);
        if (thestring.length() < 2 ||
            (thestring.length() == 2 && thestring[1] == '\0')) {
          continue;
        }

        if (kind == RoutineKind::Memcmp || kind == RoutineKind::Strncmp ||
            kind == RoutineKind::Strncasecmp || kind == RoutineKind::Memmem) {
          unsigned lenArgIdx = (kind == RoutineKind::Memmem) ? 3 : 2;
          if (auto *ilen =
                  dyn_cast<ConstantInt>(callBase->getArgOperand(lenArgIdx))) {
            if (ilen->getValue().getActiveBits() <= 64) {
              uint64_t cmpLen = ilen->getZExtValue();
              if (cmpLen < 2) { continue; }
              if (isBinary && cmpLen < thestring.length()) {
                thestring.resize(static_cast<size_t>(cmpLen));
              } else if (thestring.length() + 1 == cmpLen) {
                thestring.push_back('\0');
              }
            }
          }
        }

        if (!isBinary) {
          size_t nulPos = thestring.find('\0');
          if (nulPos != std::string::npos) {
            thestring.resize(isCmpString ? (nulPos + 1) : nulPos);
          } else if (isCmpString) {
            thestring.push_back('\0');
          }
        }

        size_t optLen = std::min(thestring.length(), kMaxAutoExtra);
        if (optLen < 3) { continue; }

        emitToken(reinterpret_cast<const uint8_t *>(thestring.data()),
                  static_cast<uint32_t>(optLen));
      }
    }
  }

  if (useFile) {
    if (!fileBuffer.empty()) {
#ifndef _WIN32
      int fd = open(dictPath, O_WRONLY | O_APPEND | O_CREAT | O_DSYNC, 0644);
#else
      int fd = _open(dictPath, _O_WRONLY | _O_APPEND | _O_CREAT | _O_BINARY,
                     _S_IREAD | _S_IWRITE);
#endif
      if (fd < 0) { FATAL("Could not open/create %s.", dictPath); }
      writeAllOrFatal(fd, fileBuffer.data(), fileBuffer.size());
#ifndef _WIN32
      if (close(fd) != 0) { FATAL("Could not close the dictionary file"); }
#else
      if (_close(fd) != 0) { FATAL("Could not close the dictionary file"); }
#endif
    }
    return PreservedAnalyses::all();
  }

  if (dictionary.empty()) { return PreservedAnalyses::all(); }

  std::sort(dictionary.begin(), dictionary.end());
  dictionary.erase(std::unique(dictionary.begin(), dictionary.end()),
                   dictionary.end());

  std::string blob;
  size_t      count = 0;
  for (const auto &token : dictionary) {
    if (blob.size() + 1 + token.length() < kMaxSectionBytes &&
        count < kMaxAutoExtras) {
      blob.push_back(static_cast<char>(static_cast<uint8_t>(token.length())));
      blob.append(token);
      ++count;
    }
  }

  if (blob.empty()) { return PreservedAnalyses::all(); }

  LLVMContext &Ctx = M.getContext();
  Constant    *init = ConstantDataArray::getString(Ctx, blob, false);
  auto        *dict =
      new GlobalVariable(M, init->getType(), true, GlobalValue::PrivateLinkage,
                         init, "libafl_dictionary_" + M.getName());
  dict->setAlignment(Align(1));
#if defined(__linux__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
  dict->setSection("libafl_token");
#elif defined(__APPLE__)
  dict->setSection("__DATA,__libafl_token");
#endif
  appendToCompilerUsed(M, {dict});

  return PreservedAnalyses::none();
}
