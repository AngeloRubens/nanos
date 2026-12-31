import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(2)
def cmd(c):
    s.sendall(c.encode() + b'\n'); time.sleep(1)
    try:
        while True:
            d = s.recv(65536)
            if not d: break
            print(d.decode(errors='replace'), end='')
    except socket.timeout:
        pass
for i in range(6):
    cmd('info registers')
    cmd('x/64gx $sp')
