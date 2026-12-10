#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// The following line is needed for shared memory testcase fuzzing
__AFL_FUZZ_INIT();

void vuln(char *buf) {
  if (strcmp(buf, "vuln") == 0) { abort(); }
}

int main(int argc, char **argv) {
  // Start the forkserver at this point (i.e., forks will happen here)
  __AFL_INIT();

  // The following five lines are for normal fuzzing.
  /*
  FILE *file = stdin;
  if (argc > 1) { file = fopen(argv[1], "rb"); }
  char  buf[16];
  char *p = fgets(buf, 16, file);
  buf[15] = 0;
  */

  // The following lines are also needed for shared memory testcase fuzzing
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;  // must be after __AFL_INIT
  int            len = __AFL_FUZZ_TESTCASE_LEN;

  if (len > 0 && buf[0] == 'b') {
    if (len > 1 && buf[1] == 'a') {
      if (len > 2 && buf[2] == 'd') { abort(); }
    }
  }
  if (len > 0) {
    char   str[16];
    size_t n = (size_t)len < sizeof(str) - 1 ? (size_t)len : sizeof(str) - 1;
    memcpy(str, buf, n);
    str[n] = '\0';
    vuln(str);
  }

  return 0;
}
