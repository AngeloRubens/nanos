import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(3)
def cmd(c, wait=1):
    s.sendall(c.encode() + b'\n'); time.sleep(wait)
    try:
        while True:
            d = s.recv(65536)
            if not d: break
            print(d.decode(errors='replace'), end='', flush=True)
    except socket.timeout:
        pass
cmd('info status'); cmd('info registers -a')
cmd('info irq'); cmd('info pic'); cmd('info qtree')
for a, n in ((0x08000000, 2), (0x08000100, 8), (0x08000180, 8), (0x08000200, 8), (0x08000300, 8), (0x08000400, 64), (0x08000c00, 16), (0x08010000, 6), (0x080100d0, 4)):
    cmd('xp /%dwx 0x%x' % (n, a))
cmd('info registers')
cmd('stop')
cmd('pmemsave 0x40000000 0x20000000 %s' % sys.argv[2], 20)
