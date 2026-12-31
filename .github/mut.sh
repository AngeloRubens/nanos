#!/bin/bash
# each mutation must make its unit test fail
bad=0
run() { # file test python-replacement-old new
  cp $1 /tmp/orig
  python3 -I - "$1" "$3" "$4" <<'P' || { echo "NOMATCH $1: $3"; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read()
if a not in s: sys.exit(1)
open(p,'w').write(s.replace(a,b,1))
P
  make -C test/unit test Q= > /tmp/m.log 2>&1
  if grep -q "$2.*\(failed\|Error\|line\)\|Error.*$2" /tmp/m.log; then echo "KILLED  $2: $3"; else echo "SURVIVED $2: $3 => $4"; tail -3 /tmp/m.log; bad=1; fi
  cp /tmp/orig $1; touch $1
}
make -C test/unit test Q= > /tmp/m.log 2>&1 && echo BASE OK || { tail -20 /tmp/m.log; exit 1; }
U=klib/ocifs_util.c
run $U ocifs_util_test 'zero(p + base_len, offset - base_len);' ';'
run $U ocifs_util_test 'MAX(base_len, offset + data_len)' '(offset + data_len)'
run $U ocifs_util_test '!(dots && c == ' '!(0 && c == '
run $U ocifs_util_test '(y % 4 == 0 && y % 100 != 0)' '(y % 4 == 0)'
run $U ocifs_util_test 'n <= 19 &&' ''
run $U ocifs_util_test 'int n = nth ?' 'int n = 0 ?'
run $U ocifs_util_test 'c < 0x20' 'c < 0x10'
S=klib/oci_sign.c
run $S oci_sign_test 'depth == 1 &&' ''
run $S oci_sign_test "json[i] == '.' ||" ''
run $S oci_sign_test 'if (j <= n)' 'if (j < n)'
run $S oci_sign_test '++digits > 19 ||' ''
run $S oci_sign_test '" content-length content-type x-content-sha256"' '" content-type content-length x-content-sha256"'
L=klib/oci_log_body.c
run $L oci_log_body_test 'max = 0x9f;' ';'
run $L oci_log_body_test 'len < n ||' ''
run $L oci_log_body_test 'i += n - 1;' ';'
run $L oci_log_body_test 'o.len = mark;' ';'
M=klib/oci_mon_body.c
run $M oci_mon_body_test 'o.len = mark;' ';'
run $M oci_mon_body_test '+ (m <= 2)' ''
D=klib/oci_md.c
run $D oci_md_test 'len > OCI_FIELD_MAX' '0'
run $D oci_md_test 'return false;
    }
    return true;
}

static boolean oci_md_extract' 'return true;
    }
    return true;
}

static boolean oci_md_extract'
exit $bad
