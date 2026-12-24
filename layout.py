import re,sys,subprocess,pathlib
WIDTH=110
out=pathlib.Path(sys.argv[2])
lit=re.compile(r'"(?:[^"\\]|\\.)*"')
for src in sorted(pathlib.Path(sys.argv[1]).glob('*.rs')):
    text=src.read_text(); table=[]
    def hide(m):
        if len(m[0])<50: return m[0]
        table.append(m[0]); return f'"@{len(table)-1:04}@'+'x'*(min(len(m[0]),68)-8)+'"'
    text=lit.sub(hide,text)
    text=re.sub(r'/\*[^*]*\*/','',text)
    text=subprocess.run(['rustfmt','--edition','2024','--config','max_width=110,use_small_heuristics=Max'],input=text,capture_output=True,text=True,check=True).stdout
    lines=[]
    for line in text.split('\n'):
        m=re.search(r'"@(\d{4})@x+"',line)
        if not m: lines.append(line); continue
        s=table[int(m[1])][1:-1]; col=m.start()
        tail=line[m.end():]
        pad=' '*(col+1); cur=line[:col]+'"'
        words=re.findall(r'[^ ]+ *| +',s)
        for w in words:
            if len(cur)+len(w)+1>WIDTH and cur.strip() not in ('','"'):
                lines.append(cur+'\\'); cur=pad
            cur+=w
        lines.append(cur+'"'+tail)
    (out/src.name).write_text('\n'.join(lines))
