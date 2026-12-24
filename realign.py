import sys,re
for p in sys.argv[1:]:
    out=[]; col=None
    for line in open(p).read().split('\n'):
        if col is not None: line=' '*col+line.lstrip()
        out.append(line)
        if line.endswith('\\'):
            if col is None:
                # the start of the open string
                body=re.sub(r'\\.', 'xx', line[:-1]); q=[i for i,c in enumerate(body) if c=='"']; col=q[-1]+1
        else: col=None
    open(p,'w').write('\n'.join(out))
