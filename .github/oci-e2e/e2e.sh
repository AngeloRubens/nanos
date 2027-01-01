#!/bin/bash
# usage: e2e.sh variant [scenario [expected]]; builds the image input files and checks the result
set -e
R=$PWD; W=$R/output/e2e; D=$R/.github/oci-e2e; B=$R/output/platform/virt
V=$1; S=${2:-reg}; E=$3
mkdir -p $W/pki
cd $W/pki
cert() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "$2" -keyout $1key.pem -out $1cert.pem 2>/dev/null
}
cert "" "/CN=fake-instance/OU=opc-tenant:faketenant"
cert i "/CN=fake-inter"
cert s "/CN=fake-server"
mv icert.pem inter.pem
cd $W
if [ $S = reg ]; then P=reg.c; ARGS=reg; else P=scen.c; ARGS="reg $S"; fi
aarch64-linux-gnu-gcc -static -O2 -Wall $D/$P -o reg -pthread
xxd -r $R/platform/virt/mbr.hex stub.img
echo 'local directory' > local-marker
K=$B/bin
RO=:ro; [ $S = excl ] && RO=
MAX=1024; case $S in evict) MAX=16 ;; dirs|toobig|inuse) MAX=16 ;; biglist) MAX=2000 ;; esac
LOG=; [ $S = logs ] && LOG='logging:(log_id:fakelog interval:5)'
$R/output/tools/bin/mkfs -b stub.img -u $B/boot/bootaa64.efi -k $B/bin/kernel.img test.img > mkfs.log <<M
(boot:(children:(klib:(children:(oci:(contents:(host:$K/oci)) ocifs:(contents:(host:$K/ocifs)) tls:(contents:(host:$K/tls)))))) children:(reg:(contents:(host:$W/reg)) mnt:(children:(oci:(children:(.local-marker:(contents:(host:$W/local-marker)))) oci-ro:(children:(.local-marker:(contents:(host:$W/local-marker))))))) klibs:bootfs program:/reg arguments:[$ARGS] environment:(USER:nanos PWD:/)
  oci:(monitoring:(disk:t disk_include_readonly:t namespace:nanos interval:60 compartment:fakecompartment) $LOG) ocifs:(region:eu-milan-1 max_objects:$MAX buckets:[(name:nanos-oci-test mount:/mnt/oci) (name:nanos-oci-test mount:"/mnt/oci-ro$RO")]))
M
rm -f reject
case $V in *reject*) touch reject ;; esac
sudo unshare -nm $D/run.sh $R $W $S
sudo chmod a+r console.log server.log
grep -a 'REG_\|ocifs\|frame trace\|assert\|OCI' console.log | cut -c1-200 | head -60 || true
grep -v 'METRIC' server.log | tail -30 | cut -c1-200
passed() { grep -aq 'REG_DONE result=PASS' console.log && ! grep -aq 'frame trace' console.log; }
failed() { grep -aq "REG_FAIL step=$1 " console.log; }
if [ $S != reg ]; then
  if [ $S = logs ]; then
    ok() { passed && grep -q MARKER_ACCEPTED server.log; }
  elif [ $S = rekey ]; then
    # At least 6 token requests, with one session key for each of the two klibs.
    keys() { grep AUTH_KEYS server.log | tail -1 | awk '{print ($3 >= 6) ? $4 : 0}'; }
    ok() { passed && [ $(keys) = 2 ]; }
  else
    ok() { passed; }
  fi
  case $E in
  "") ok ;;
  crash) grep -aq 'frame trace\|assertion' console.log ;;
  nomarker) passed && ! grep -q MARKER_ACCEPTED server.log ;;
  newkeys) passed && [ $(keys) -gt 2 ] ;;
  hang) ! grep -aq 'REG_DONE result=PASS' console.log ;;
  *) failed $E ;;
  esac
  exit
fi
grep METRIC_DEVICE server.log | awk '{print $3}' | sort -u | tee devices
second() { grep -q '^oci:nanos-oci-test:2$' devices; }
case $V in
fixed) passed && second ;;
revert-mtime) failed ro_mtime && second ;;
revert-header) failed ro_mtime && second ;;
revert-window) failed read_speed ;;
revert-label) passed && ! second ;;
revert-large) failed big_write ;;
revert-tls) failed big_write ;;
reject) grep -aq REG_DONE console.log && ! grep -aq 'frame trace' console.log ;;
reject-revert-pages) grep -a -A4 'frame trace' console.log ;;
*) false ;;
esac
