# usage: python3 -I revert.py name; undoes one fix, failing if the code it changes is not found
import subprocess, sys

def sub(path, old, new, count=1):
    s = open(path).read()
    if s.count(old) != count:
        sys.exit('%s: expected %d of %r, found %d' % (path, count, old, s.count(old)))
    open(path, 'w').write(s.replace(old, new))

def git(*args):
    return subprocess.check_output(('git',) + args)

def commit(msg):
    return git('log', '--no-merges', '--format=%H', '--grep=' + msg, '-1').decode().strip()

# Restores the files to what they were before the commit with the given message.
def unapply(msg, *paths):
    c = commit(msg)
    if not c:
        sys.exit('no commit ' + msg)
    patch = git('show', c, '--', *paths)
    subprocess.run(('git', 'apply', '-R'), input=patch, check=True)

F = 'klib/ocifs.c'
name = sys.argv[1]
if name == 'partial':
    sub(F, '            parent->partial = true;\n', '            parent->partial = false;\n')
elif name == 'getdents':
    unapply('fail getdents instead of listing', 'src/unix/syscall.c')
elif name == 'cwd':
    sub(F, '(p->cwd == obj->ino)', '(p->cwd == obj->ino) && false')
elif name == 'dirfd':
    sub(F, '(f->n == obj->ino))', '(f->n == obj->ino) && false)')
elif name == 'rekey':
    sub('klib/oci_auth.c', '(mbedtls_pk_get_type(&oci_auth.session) == MBEDTLS_PK_NONE) &&',
        '(mbedtls_pk_free(&oci_auth.session), mbedtls_pk_init(&oci_auth.session), 1) &&')
elif name == 'exclusive':
    sub(F, 'ocifs_put_empty(vol, obj->key, true)', 'ocifs_put_empty(vol, obj->key, false)')
elif name == 'dirs':
    sub(F, 'is_dir(obj->md) ? tuple_count', 'is_dir(obj->md) ? true || tuple_count')
elif name == 'dirty':
    sub(F, 'ocifs_obj_open(obj) || ocifs_obj_dirty(obj))',
        'ocifs_obj_open(obj) || (ocifs_obj_dirty(obj) && false))')
elif name == 'samename':
    sub(F, 'if (is_dir(md) == dir_entry || !obj->stale) {', 'if (dir_entry || !dir_entry) {')
elif name == 'drain':
    sub(F, '    context ctx = current_context();\n    spin_lock(&fsf->lock);\n    if (!list_empty',
        '    context ctx = current_context();\n    spin_lock(&fsf->lock);\n'
        '    if (!ctx && !list_empty')
elif name == 'hold':
    sub(F, '        if (held) {\n', '        if (held && !held) {\n')
elif name == 'requeue':
    sub(F, '    if (discard) {\n', '    if (discard || !discard) {\n')
elif name == 'directclose':
    unapply('do not invoke the sent and error callbacks', 'src/net/direct.c')
elif name == 'discard':
    sub(F, 'obj ? ocifs_status(-ENOMEM) : STATUS_OK', 'ocifs_status(obj ? -ENOMEM : -ENOENT)')
elif name == 'short':
    sub(F, 'return start >= size || len >=', 'return start >= 0 * len || start >= size || len >=')
elif name == 'putretry':
    sub(F, 'if (io->data && ocifs_io_retry(', 'if (!io->data && ocifs_io_retry(')
elif name == 'stale':
    sub(F, ' && ocifs_readdir(vol, obj) < 0 && !obj->listed)', ' && ocifs_readdir(vol, obj) < 0)')
elif name == 'listlimit':
    sub('klib/ocifs_util.c', 'limit=250', 'limit=1000')
elif name == 'meta':
    sub('klib/oci_platform.c', 'if (!oci.md.canonical_region.len)', 'if (0)')
elif name == 'log404':
    sub('klib/oci_log.c', 'code == 404 || code == 429', 'code == 429')
elif name == 'truncpath':
    unapply('get inode numbers from the filesystem in truncate', 'src/unix/syscall.c')
elif name == 'timeout':
    unapply('fail an HTTP request that gets no response in time', 'klib/net_utils.c')
elif name == 'tlsqueue':
    unapply('do not invoke the input handler of an application', 'klib/mbedtls.c')
    unapply('bound the queued ciphertext', 'klib/mbedtls.c')
elif name == 'bootstrap':
    sub('src/kernel/init.c', 'static u64 bootstrap_limit;',
        'BSS_RO_AFTER_INIT static u64 bootstrap_limit;')
elif name == 'httpcase':
    unapply('match Content-Length and Transfer-Encoding', 'src/http/http.c')
elif name == 'readfault':
    sub('src/kernel/pagecache.c', 'range_span(q), true)', 'range_span(q), false)')
elif name == 'revert-header':
    for h in ('Content-Length', 'Last-Modified'):
        s = open(F).read()
        open(F, 'w').write(s.replace('ocifs_header(resp, ss("%s"))' % h, 'get(resp, sym(%s))' % h))
    s = open(F).read()
    a = s.index('closure_function(2, 2, boolean, ocifs_find_header')
    b = s.index('static void ocifs_resp_store')
    open(F, 'w').write(s[:a] + s[b:])
elif name == 'revert-window':
    unapply('length of the whole pbuf chain', 'src/net/direct.c')
elif name == 'revert-mtime':
    sub(F, 'ocifs_set_mtime(md, mtime);', 'filesystem_set_mtime(fs, md, mtime);')
    s = open(F).read()
    a = s.index('/* filesystem_set_mtime() fails')
    b = s.index('static int ocifs_get_fsfile')
    open(F, 'w').write(s[:a] + s[b:])
elif name == 'revert-label':
    sub(F, 'ocifs_volume_create(ocifs.h, spec, nth);', 'ocifs_volume_create(ocifs.h, spec, 0 * nth);')
elif name == 'revert-large':
    sub(F, 'if (len <= OCIFS_GET_MAX)', 'if (len || !len)', 2)
elif name == 'revert-pages':
    sub(F, 'pageflags_minpage(pageflags_writable(pageflags_memory()))',
        'pageflags_writable(pageflags_memory())')
    # The request body is sent itself, as before requests were retried.
    sub(F, '(io->tries < OCIFS_RETRY_MAX) ?', '(io->tries < 0) ?')
elif name == 'revert-tls':
    sub('klib/mbedtls.c', 'buffer b = allocate_buffer(&conn->out_heap, len);',
        'buffer b = wrap_buffer(&conn->out_heap, (void *)buf, len);')
    sub('klib/mbedtls.c', '    assert(buffer_write(b, buf, len));\n', '')
else:
    sys.exit('unknown fix ' + name)
subprocess.check_call(('git', 'diff', '--stat'))
