"""One-time source generator: the Python parser tree as Rust builder code."""
import argparse, inspect, json, os, sys, collections, pathlib, re
for k in list(os.environ):
    if k.startswith('AKDBX') or k.startswith('XDG'): del os.environ[k]
os.environ['HOME']='/HOME'
origin={}
real=argparse._SubParsersAction.add_parser
def add(self,name,**kw):
    p=real(self,name,**kw); 
    f=[os.path.basename(x.filename) for x in inspect.stack()[1:4]]
    f=[x for x in f if x.endswith('.py') and x!='argparse.py']
    origin[id(p)]=f[0][:-3]; return p
argparse._SubParsersAction.add_parser=add
from akdbx import cli
top=cli.parser()
fmt=argparse.HelpFormatter
def rs(s): 
    return json.dumps(s,ensure_ascii=False).replace('\\u007f','\\u{7f}') if isinstance(s,str) else s
def expand(p,a):
    f=p._get_formatter(); return f._expand_help(a)
def typed(a,out):
    t=getattr(a.type,'__name__',a.type)
    if t is None: return
    m={'Path':'.path()','int':'.int()','float':'.float()'}.get(t)
    out.append(m or {'minutes':'.of("minutes", types::minutes)','_name':'.of("_name", types::source_name)','field_list':'.of("field_list", types::identity_fields)','_socket_option':'.of("_socket_option", types::socket)','timeout_seconds':'.of("timeout_seconds", types::timeout_seconds)','<lambda>':'.of("<lambda>", any_int)'}[t])
def arg(p,a):
    o=[]; n=type(a).__name__
    if a.option_strings:
        first=a.option_strings[0]
        rest=[x for x in a.option_strings[1:]]
        natural=(next((x for x in a.option_strings if x.startswith('--')),first)).lstrip('-').replace('-','_')
        base=first.lstrip('-').replace('-','_')
        if n=='_StoreTrueAction': o.append(f'Arg::flag({rs(first)})')
        elif n=='_StoreFalseAction': o.append(f'Arg::off_flag({rs(first)})')
        elif n=='BooleanOptionalAction': o.append(f'Arg::switch({rs(first)})'); rest=[]
        elif n=='_StoreConstAction': o.append(f'Arg::constant({rs(first)}, '+('Value::Flag(false)' if a.const is False else f'Value::Text({rs(a.const)}.to_owned())')+')')
        else: o.append(f'Arg::option({rs(first)})')
        for r in rest: o.append(f'.also({rs(r)})')
        if a.dest!=base: o.append(f'.dest({rs(a.dest)})')
    else:
        o.append(f'Arg::word({rs(a.dest)})')
    if n=='_AppendAction': o.append('.repeated()')
    if n=='_OneAction': o.append('.once()')
    typed(a,o)
    if a.nargs=='?': o.append('.optional()')
    elif a.nargs=='+': o.append('.many()')
    elif a.nargs=='...': o.append('.rest()')
    elif a.nargs not in (None,0): raise Exception(a)
    if a.choices is not None: o.append('.choices(&['+', '.join(map(rs,a.choices))+'])')
    if a.metavar is not None: o.append(f'.metavar({rs(a.metavar)})')
    if a.option_strings and a.required: o.append('.required()')
    if not a.option_strings and not a.required and a.nargs not in ('?','...'): raise Exception('positional not required %s'%a)
    d=a.default
    std={'_StoreTrueAction':False,'_StoreFalseAction':True,'BooleanOptionalAction':True}.get(n)
    if d is not None and not (n in ('_StoreTrueAction','_StoreFalseAction','BooleanOptionalAction') and d is std):
        if isinstance(d,bool): o.append(f'.default(Value::Flag({str(d).lower()}))')
        elif isinstance(d,int): o.append(f'.default(Value::Int({d}))')
        elif isinstance(d,float): o.append(f'.default(Value::Float({d!r}))')
        elif isinstance(d,str): o.append(f'.default_text({rs(d)})')
        elif isinstance(d,pathlib.Path): o.append(f'.default_text({rs(str(d))}) /*PATH*/')
        elif isinstance(d,(list,tuple)): o.append(f'.default(Value::List(vec![/*{d}*/]))')
        else: raise Exception(repr(d))
    if a.help is argparse.SUPPRESS: o.append('.hidden()')
    elif a.help is not None: o.append(f'.help({rs(expand(p,a))})')
    return ''.join(o)
def parser(p):
    o=['Parser::new("")']
    if p.description: 
        f=p._get_formatter(); o.append(f'.about({rs(p.description % dict(prog=p.prog) if "%(prog)" in p.description else p.description)})')
    groups={id(a):g for g in p._mutually_exclusive_groups for a in g._group_actions}
    done=set()
    for a in p._actions:
        if id(a) in done or isinstance(a,(argparse._HelpAction,)): continue
        if isinstance(a,argparse._VersionAction): o.append('.version(crate::VERSION)'); continue
        if isinstance(a,argparse._SubParsersAction):
            assert a.required and a.metavar is None and a.help is None
            o.append(f'.commands({rs(a.dest)}, [{subs(a)}])'); continue
        g=groups.get(id(a))
        if g:
            idx=[p._actions.index(x) for x in g._group_actions]
            if idx!=list(range(idx[0],idx[0]+len(idx))): print('GROUP NOT CONTIGUOUS',p.prog,file=sys.stderr)
            done.update(id(x) for x in g._group_actions)
            o.append(f'.one_of({str(g.required).lower()}, ['+', '.join(arg(p,x) for x in g._group_actions)+'])')
        else: o.append(f'.arg({arg(p,a)})')
    return ''.join(o)
def sub(a,name,p):
    h=next((c.help for c in a._choices_actions if c.dest==name),None)
    if h is not None and '%' in h: h=h%dict(prog='')
    return parser(p).replace('Parser::new("")',f'Parser::new({rs(name)})'+('' if h is None else f'.summary({rs(h)})'),1)
def subs(a): return ', '.join(sub(a,n,p) for n,p in a._name_parser_map.items())
S=next(a for a in top._actions if isinstance(a,argparse._SubParsersAction))
mods=collections.OrderedDict()
order=[]
for n,p in S._name_parser_map.items():
    m=origin[id(p)]
    if not order or order[-1]!=m: order.append(m)
    mods.setdefault(m,[]).append(sub(S,n,p))
print(order,file=sys.stderr)
out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
names={}
for m,items in mods.items():
    f=m.replace('_cli','') if m!='cli' else 'core'
    names[m]=f
    text='use super::*;\n\npub(super) fn commands() -> Vec<Parser> { vec!['+', '.join(items)+'] }\n'
    (out/f'{f}.rs').write_text(text)
topargs=[a for a in top._actions if not isinstance(a,(argparse._HelpAction,argparse._SubParsersAction))]
print(''.join('.version(crate::VERSION)' if isinstance(a,argparse._VersionAction) else f'.arg({arg(top,a)})' for a in topargs))
print([names[m] for m in order])
