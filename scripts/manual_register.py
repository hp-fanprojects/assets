"""Manual registration without editing JSON. Only already uploaded, standalone authorized patches."""
import hashlib, html, json, os, re, struct, subprocess
from pathlib import Path
from urllib.parse import quote, urlparse
import ingest_assets as a

ROOT=a.ROOT
CATALOG=ROOT/"manifests/original-rom-checksums.json"
# Existing H!P production verified base. Other SHA-256 values require a trusted reference.
KNOWN={"41cb23d8dccc8ebd7c649cd8fbb58eeace6e2fdc":"3d0c79f1627022e18765766f6cb5ea067f6b5bf7dca115552189ad65a5c3a8ac"}
NAMES={"english":("Edição em inglês","Inglês"),"pt-br":("Português brasileiro","Português brasileiro"),"spanish":("Edição em espanhol","Espanhol"),"standard":("Edição única",None),"ex":("Padrão EX",None),"vanilla":("Vanilla",None)}

def identify_post(s):
    if re.fullmatch(r"[1-9]\d{0,23}",s): return s
    m=re.fullmatch(r"https://www\.blogger\.com/blog/post/edit/3739049137800463661/([1-9]\d{0,23})(?:[?#].*)?",s)
    a.check(m,"Informe o ID ou URL do editor do blog Mídias H!P.")
    return m[1]

def pick_file(folder,filename):
    a.check(folder.is_dir() and not folder.is_symlink() and folder.resolve().is_relative_to((ROOT/"patches").resolve()),"Pasta da versão não localizada.")
    if filename:
        fmt=a.patch_format(filename)
        a.check(fmt in ("ups","bps","ips","xdelta"),"Formato não suportado.")
        return a.original_path(folder,filename,fmt)
    options=[p for p in folder.iterdir() if p.is_file() and not p.is_symlink() and p.suffix.lower() in a.PATCH_SUFFIXES]
    a.check(len(options)==1,"Não há um único patch na pasta. Informe seu nome original.")
    return a.original_path(folder,options[0].name,a.patch_format(options[0].name))

def build(inputs, commit):
    post=identify_post(inputs["post"].strip())
    slug=a.ident(inputs["slug"].strip())
    version=inputs["version"].strip()
    a.check(re.fullmatch(r"v[0-9][a-zA-Z0-9.-]{0,78}",version),"Versão inválida: use v1.0 ou v2-12-26.")
    folder=ROOT/"patches"/slug/a.ident(version.lower().replace(".","-"))
    edition=a.ident(inputs.get("edition","standard").strip() or "standard")
    file=pick_file(folder,inputs.get("filename","").strip())
    fmt=a.patch_format(file.name)
    a.check(0<file.stat().st_size<=a.LIMIT,"Patch acima de 64 MiB ou vazio.")
    raw=file.read_bytes()
    base_crc=inputs.get("base_crc32","").strip().lower()
    srcsize=None
    if fmt in ("ups","bps"):
        a.check(len(raw)>=18 and raw[:4]==(b"UPS1" if fmt=="ups" else b"BPS1"),"Formato interno incorreto.")
        crc=f"{struct.unpack('<I',raw[-12:-8])[0]:08x}"
        a.check(not base_crc or base_crc==crc,"CRC informado difere do patch.")
        base_crc=crc
        srcsize,_=a.read_var(raw,4,len(raw)-12)
    a.check(re.fullmatch(r"[0-9a-f]{8}",base_crc),"IPS/XDelta exigem CRC32 do jogo-base indicado pelo autor.")
    catalog=json.loads(CATALOG.read_text())["entries"]
    matches=[r for r in catalog if r["crc32"].lower()==base_crc and (srcsize is None or r["size"]==srcsize)]
    a.check(len(matches)==1,"Jogo-base não encontrado de forma única no catálogo H!P; revisão manual necessária.")
    b=matches[0]
    provided=inputs.get("base_sha256","").strip().lower()
    known=KNOWN.get(b["sha1"].lower())
    a.check(not known or not provided or known==provided,"SHA-256 informado difere do jogo-base conhecido.")
    base=known or provided
    a.check(re.fullmatch(r"[0-9a-f]{64}",base or ""),"Jogo-base identificado, mas SHA-256 confiável não cadastrado. Informe-o a partir de uma referência verificada.")
    expected=inputs.get("patch_sha256","").strip().lower()
    a.check(not expected or re.fullmatch(r"[0-9a-f]{64}",expected),"SHA-256 do patch inválido.")
    if fmt in ("ips","xdelta"): a.check(bool(expected),"IPS/XDelta exigem SHA-256 do patch confirmado pelo desenvolvedor.")
    digest=a.verify_patch(raw,{"format":fmt,"base_crc32":base_crc,"expected_sha256":expected,"source_size":b["size"],"allow_native_xdelta":True})
    a.check(re.fullmatch(r"[a-f0-9]{40}",commit),"Commit inválido.")
    rel=file.relative_to(ROOT).as_posix()
    name,language=NAMES.get(edition,(edition,None))
    base_name=f'{b["title"]} ({b["region"]}) Rev {b["revision"]}'
    url="https://raw.githubusercontent.com/hp-fanprojects/assets/"+commit+"/"+quote(rel,safe="/")
    source=inputs.get("source_url","").strip()
    if source:
        u=urlparse(source)
        a.check(u.scheme=="https" and u.hostname and not u.username and not u.password and not u.fragment,"Use uma referência pública HTTPS do autor.")
        a.check(not u.hostname.lower().endswith("hackdex.app"),"Não utilize catálogo concorrente como referência pública.")
    record={"edition_id":edition,"version":version,"platform":b["platform"],"format":fmt,"base_sha256":base,"patch_sha256":digest,"source_url":source,"source_verified":False,"redistribution_approved":False,"current":True,"base_name":base_name,"language":language,"edition":name,"patch_url":url}
    return post,record,rel

def register(post,row,manifest):
    a.check(row["source_verified"] and row["redistribution_approved"] and row["source_url"],"Confirme a autorização e a referência do desenvolvedor.")
    group=manifest["posts"].setdefault(post,{"editions":[]})
    entries=group["editions"]
    for old in entries:
        if old["edition_id"]==row["edition_id"] and old["version"]==row["version"]:
            a.check(old["patch_sha256"]==row["patch_sha256"],"A edição e versão já existem com outro arquivo. Use uma nova versão.")
    entries[:]=[e for e in entries if (e["edition_id"],e["version"])!=(row["edition_id"],row["version"])]
    for old in entries:
        if old["edition_id"]==row["edition_id"]: old["current"]=False
    entries.append(row)

def markup(row):
    e=html.escape
    ed=e(row["edition_id"],quote=True)
    ver=e(row["version"],quote=True)
    lang=e(row["language"] or "")
    title=e(row["edition"])
    base=e(row["base_name"])
    platform=e(row["platform"])
    fmt=e(row["format"].upper())
    return f'''<section class="hp-dc" aria-label="Central de Downloads">
<div class="hp-dc-head"><div class="hp-dc-brand"><span class="hp-dc-ball" aria-hidden="true"></span><div><span class="hp-dc-kicker">MÍDIAS HEY!PIKACHU</span><h2 class="hp-dc-title">Central de Downloads</h2></div></div><div class="hp-dc-version"><div><small>Versão disponível</small><strong>{ver}</strong><small>{lang}</small></div><span class="hp-dc-current">VERSÃO ATUAL</span></div></div>
<div class="hp-dc-body"><div class="hp-dc-editions"><div class="hp-dc-edition" data-hp-release="{ed}" data-hp-version="{ver}"><div class="hp-dc-edition-top"><span class="hp-dc-disk" aria-hidden="true"></span><div><strong>{title}</strong><small>{platform} · {ver} · Base: {base}</small></div></div>
<div class="hp-dc-actions"><button class="hp-dc-btn hp-dc-apply" type="button" data-hp-dc-apply="true" aria-haspopup="dialog" disabled="disabled"><i class="fas fa-gamepad" aria-hidden="true"></i> Aplicar patch</button><button class="hp-dc-btn" type="button" data-hp-dc-download="true" disabled="disabled"><i class="fas fa-download" aria-hidden="true"></i> Baixar patch</button></div><small class="hp-dc-notice">Patch integrado · {fmt}</small></div></div>
<div class="hp-dc-foot"><button type="button" data-hp-rights-open="true" aria-haspopup="dialog" aria-controls="hp-media-rights-dialog"><i class="fas fa-shield-alt" aria-hidden="true"></i> Aviso e Direitos Autorais</button><small>Projeto independente criado por fãs. Utilize uma cópia legalmente obtida do jogo-base.</small></div></div></section>'''

def run():
    inputs={k:os.getenv("HP_"+k.upper(),"") for k in ("post","slug","version","edition","filename","base_crc32","base_sha256","patch_sha256","source_url")}
    dry=os.getenv("HP_DRY_RUN")=="true"
    commit=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
    post,row,rel=build(inputs,commit)
    print("Patch:",rel,"|",row["format"].upper(),"| base:",row["base_name"],"| SHA-256:",row["patch_sha256"])
    if dry:
        print("Validação estrutural concluída; nenhum registro foi publicado.")
        return
    a.check(os.getenv("HP_AUTHORIZED")=="true" and bool(row["source_url"]),"Autorização de redistribuição e referência do autor obrigatórias.")
    row["source_verified"]=True
    row["redistribution_approved"]=True
    manifest=json.loads(a.REG.read_text())
    register(post,row,manifest)
    a.write_json(a.REG,manifest)
    summary=Path(os.environ["GITHUB_STEP_SUMMARY"])
    with summary.open("a",encoding="utf-8") as f:
        f.write("## Patch registrado\n\n- Post: "+post+"\n- Versão: "+row["version"]+"\n- Base: "+row["base_name"]+"\n\n### HTML da Central (edição individual)\n\nCole no Blogger em modo HTML, substituindo o quadro de exemplo. Se houver várias edições, reúna os cartões em uma Central. Teste antes de publicar.\n\n```html\n"+markup(row)+"\n```\n")

if __name__=="__main__": run()
