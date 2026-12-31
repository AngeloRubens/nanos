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
aarch64-linux-gnu-gcc -static -O2 -Wall $D/scen.c -o reg -pthread
xxd -r $R/platform/virt/mbr.hex stub.img
echo 'local directory' > local-marker
K=$B/bin
$R/output/tools/bin/mkfs -b stub.img -u $B/boot/bootaa64.efi -k $B/bin/kernel.img test.img > mkfs.log <<M
(boot:(children:(klib:(children:(oci:(contents:(host:$K/oci)) ocifs:(contents:(host:$K/ocifs)) tls:(contents:(host:$K/tls)))))) children:(reg:(contents:(host:$W/reg)) mnt:(children:(oci:(children:(.local-marker:(contents:(host:$W/local-marker)))) oci-ro:(children:(.local-marker:(contents:(host:$W/local-marker))))))) klibs:bootfs program:/reg arguments:[reg $1] environment:(USER:nanos PWD:/)
  oci:(monitoring:(disk:t disk_include_readonly:t namespace:nanos interval:60 compartment:fakecompartment)) ocifs:(max_objects:16 region:eu-milan-1 buckets:[(name:nanos-oci-test mount:/mnt/oci) (name:nanos-oci-test mount:"/mnt/oci-ro:ro")]))
M
sudo unshare -nm $D/run.sh $R $W $1
sudo chmod a+r console.log server.log
echo ==== console; grep -a 'SCEN\|ocifs\|assert\|frame trace\|fault\|halt\|OCI' console.log | head -80
echo ==== console tail; tail -c 3000 console.log
echo ==== server; grep -v 'METRIC' server.log | tail -60
