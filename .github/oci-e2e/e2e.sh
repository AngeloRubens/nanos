#!/bin/bash
# usage: e2e.sh variant; builds the image input files and checks the result of the variant
set -e
R=$PWD; W=$R/output/e2e; D=$R/.github/oci-e2e; B=$R/output/platform/virt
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
aarch64-linux-gnu-gcc -static -O2 -Wall $D/reg.c -o reg
xxd -r $R/platform/virt/mbr.hex stub.img
echo 'local directory' > local-marker
K=$B/bin
$R/output/tools/bin/mkfs -b stub.img -u $B/boot/bootaa64.efi -k $B/bin/kernel.img test.img > mkfs.log <<M
(boot:(children:(klib:(children:(oci:(contents:(host:$K/oci)) ocifs:(contents:(host:$K/ocifs)) tls:(contents:(host:$K/tls)))))) children:(reg:(contents:(host:$W/reg)) mnt:(children:(oci:(children:(.local-marker:(contents:(host:$W/local-marker)))) oci-ro:(children:(.local-marker:(contents:(host:$W/local-marker))))))) klibs:bootfs program:/reg arguments:[reg] environment:(USER:nanos PWD:/)
  oci:(monitoring:(disk:t disk_include_readonly:t namespace:nanos interval:60 compartment:fakecompartment)) ocifs:(region:eu-milan-1 buckets:[(name:nanos-oci-test mount:/mnt/oci) (name:nanos-oci-test mount:"/mnt/oci-ro:ro")]))
M
rm -f reject
case $1 in *reject*) touch reject ;; esac
sudo unshare -nm $D/run.sh $R $W
sudo chmod a+r *.log mem.bin tap.pcap 2>/dev/null; if [ -e mem.bin ]; then gzip -1c mem.bin > mem.bin.gz; fi; [ ! -e regs.txt ]; exit
sudo chmod a+r console.log server.log
grep -a 'REG_\|ocifs:\|frame trace' console.log || true
grep METRIC_DEVICE server.log | awk '{print $3}' | sort -u | tee devices
passed() { grep -aq 'REG_DONE result=PASS' console.log; }
failed() { grep -aq "REG_FAIL step=$1 " console.log; }
second() { grep -q '^oci:nanos-oci-test:2$' devices; }
case $1 in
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
