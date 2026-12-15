#ifndef LIBAFL_COMMON_LLVM_H
#define LIBAFL_COMMON_LLVM_H

#include <stdio.h>
#include <stdlib.h>

#include "llvm/Config/llvm-config.h"

/* #if LLVM_VERSION_STRING >= "4.0.1" */
#define HAVE_VECTOR_INTRINSICS 1

#include <optional>

// all llvm includes and friends
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IR/CFG.h"
#if LLVM_VERSION_MAJOR >= 22
  #include "llvm/Plugins/PassPlugin.h"
#else
  #include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/PassManager.h"
#if LLVM_VERSION_MAJOR >= 17
  #include "llvm/TargetParser/Triple.h"
#else
  #include "llvm/ADT/Triple.h"
#endif

#if LLVM_VERSION_MAJOR >= 21
  // None is only used in libafl_cc as the second parameter of MDNode::get()
  // that param is an ArrayRef, which can no longer be constructed with a
  // nullopt since LLVM 21+
  //
  // Keep these around to keep IWYU quiet
  #include "llvm/ADT/ArrayRef.h"
namespace llvm {
class Metadata;
}
inline constexpr llvm::ArrayRef<llvm::Metadata *> None{};
#elif LLVM_VERSION_MAJOR >= 16
// None constant being deprecated for LLVM-16, it is recommended
// to use the std::nullopt_t type instead. (#1010)
constexpr std::nullopt_t None = std::nullopt;
#endif

#define FATAL(...)                          \
  do {                                      \
    fprintf(stderr, "FATAL: " __VA_ARGS__); \
    exit(1);                                \
  } while (0)

static inline uint32_t RandBelow(uint32_t max) {
  return static_cast<uint32_t>(rand()) % (max + 1);
}

/* LLVM 15 uses StringRef::startswith; LLVM 16+ provides starts_with. */
static inline bool aflStartsWith(llvm::StringRef S, llvm::StringRef Prefix) {
#if LLVM_VERSION_MAJOR >= 16
  return S.starts_with(Prefix);
#else
  return S.startswith(Prefix);
#endif
}

/* Mark an instruction so sanitizer passes ignore it. */
static inline void setNoSanitizeMetadata(llvm::Instruction *I) {
#if LLVM_VERSION_MAJOR >= 19
  I->setNoSanitizeMetadata();
#else
  I->setMetadata(llvm::LLVMContext::MD_nosanitize,
                 llvm::MDNode::get(I->getContext(), {}));
#endif
}

/* Mark a synthetic hook instruction so instrumentation and token passes skip
 * it. */
static inline void setAflSkipMetadata(llvm::Instruction *I) {
  I->setMetadata("afl.skip", llvm::MDNode::get(I->getContext(), {}));
}

/* Mark an already-hooked target instruction so repeated CmpLog runs (e.g. LTO)
   skip it without hiding it from AutoTokens. */
static inline void setCmpLogSkipMetadata(llvm::Instruction *I) {
  I->setMetadata("libafl.cmplog.skip", llvm::MDNode::get(I->getContext(), {}));
}

static inline bool hasCmpLogSkipMetadata(const llvm::Instruction *I) {
  return I->getMetadata("afl.skip") != nullptr ||
         I->getMetadata("libafl.cmplog.skip") != nullptr;
}

/* True when the target module supports 128-bit CmpLog runtime hooks
   (64-bit pointer non-Windows targets; excludes ILP32 ABIs such as x32). */
static inline bool targetSupports128BitCmpLog(const llvm::Module &M) {
#if LLVM_VERSION_MAJOR <= 20
  llvm::Triple triple(M.getTargetTriple());
#else
  const auto &triple = M.getTargetTriple();
#endif
  return M.getDataLayout().getPointerSizeInBits() >= 64 &&
         !triple.isOSWindows();
}

/* Function that we never instrument or analyze */
/* Note: this ignore check is also called in isInInstrumentList() */
static inline bool isIgnoreFunction(const llvm::Function *F) {
  // Starting from "LLVMFuzzer" these are functions used in libfuzzer based
  // fuzzing campaign installations, e.g. oss-fuzz

  static constexpr const char *ignoreList[] = {

      "asan.",
      "llvm.",
      "sancov.",
      "__ubsan",
      "ign.",
      "__afl",
      "_fini",
      "__libc_",
      "__asan",
      "__msan",
      "__cmplog",
      "__sancov",
      "__san",
      "__cxx_",
      "__decide_deferred",
      "_GLOBAL",
      "_ZZN6__asan",
      "_ZZN6__lsan",
      "msan.",
      "LLVMFuzzerM",
      "LLVMFuzzerC",
      "LLVMFuzzerI",
      "maybe_duplicate_stderr",
      "discard_output",
      "close_stdout",
      "dup_and_close_stderr",
      "maybe_close_fd_mask",
      "ExecuteFilesOnyByOne"

  };

  for (auto const &ignoreListFunc : ignoreList) {
    if (aflStartsWith(F->getName(), ignoreListFunc)) { return true; }
  }

  // Keep substring patterns narrow so mangled user-written C++ functions
  // (e.g. types in anonymous namespaces containing "_GLOBAL__") are not
  // skipped (AFL++ #1927).
  static constexpr const char *ignoreSubstringList[] = {

      "__asan",     "__msan",       "__ubsan",    "__lsan",  "__san",
      "__sanitize", "DebugCounter", "DwarfDebug", "DebugLoc"

  };

  for (auto const &ignoreListFunc : ignoreSubstringList) {
    // hexcoder: F->getName().contains() not avaiilable in llvm 3.8.0
    if (llvm::StringRef::npos != F->getName().find(ignoreListFunc)) {
      return true;
    }
  }

  return false;
}

#endif  // LIBAFL_COMMON_LLVM_H
