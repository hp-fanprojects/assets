"""Import publicly distributed project screenshots and verified standalone BPS, UPS and IPS patches.
Run in a checkout of hp-fanprojects/assets. No ROM files, no hidden endpoints.
"""
import gzip, hashlib, json, lzma, os, re, struct, sys, zlib
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse, quote
from urllib.request import Request, urlopen
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
JOBS = ROOT / "requests"
REG = ROOT / "manifests/post-patches.json"
OUT = ROOT / "manifests/import-results.json"
LIMIT = 64 * 1024 * 1024
def check(ok, msg):
    if not ok: raise ValueError(msg)
def ident(s):
    check(isinstance(s,str) and re.fullmatch(r"[a-z0-9][a-z0-9-]*",s),"Invalid identifier")
    return s
def approved(s):
    return s.get("source_verified") is True and ((s.get("redistribution_approved") is True and bool(s.get("permission_reference"))) or (s.get("public_creator_release") is True and s.get("redistribution_restricted") is not True and bool(s.get("release_page"))))
def public_screenshot(s):
    return s.get("source_verified") is True and s.get("public_project_screenshot") is True and s.get("redistribution_restricted") is not True

def read_file(s, limit):
    u = urlparse(s["url"])
    check(u.scheme=="https" and u.hostname and not u.username and not u.password,"Public HTTPS only")
    with urlopen(Request(s["url"],headers={"User-Agent":"HP-FanProjects/1.0"}),timeout=30) as f:
        final = urlparse(f.geturl())
        check(final.scheme=="https" and (final.hostname==u.hostname or (u.hostname=="github.com" and "/releases/download/" in u.path and final.hostname in ("release-assets.githubusercontent.com","objects.githubusercontent.com","github-releases.githubusercontent.com"))),"Redirect to another host requires review")
        data = f.read(limit+1)
    check(0<len(data)<=limit,"Invalid file size")
    return data
def write(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(b)
def write_json(p,obj):
    write(p,(json.dumps(obj,ensure_ascii=False,indent=2)+"\n").encode())
def verify_bps(data,s):
    check(len(data)>=16 and data[:4]==b"BPS1","Not a standalone BPS patch")
    crc_base,crc_target,crc_patch=struct.unpack("<III",data[-12:])
    check(zlib.crc32(data[:-4])&0xffffffff==crc_patch,"Invalid patch CRC")
    check(re.fullmatch(r"[0-9a-fA-F]{8}",s.get("base_crc32","")),"Trusted base CRC32 required")
    check(crc_base==int(s["base_crc32"],16),"BPS base CRC mismatch")
    if s.get("expected_bytes"): check(len(data)==s["expected_bytes"],"Unexpected patch size")
    if s.get("target_crc32"): check(crc_target==int(s["target_crc32"],16),"BPS target CRC mismatch")
    digest=hashlib.sha256(data).hexdigest()
    if s.get("expected_sha256"): check(digest==s["expected_sha256"].lower(),"Published SHA-256 mismatch")
    return digest

def read_var(data, p, end):
    value, shift = 0, 1
    for _ in range(8):
        check(p < end, "Truncated patch number")
        b = data[p]; p += 1
        value += (b & 127) * shift
        check(value <= (1 << 53)-1, "Invalid patch number")
        if b & 128: return value, p
        shift <<= 7
        value += shift
    raise ValueError("Invalid patch number")

ROM_LIMIT = 128 * 1024 * 1024
def verify_ups(data,s):
    check(len(data)>=18 and data[:4]==b"UPS1","Not a standalone UPS patch")
    end=len(data)-12
    base,target,patch=struct.unpack("<III",data[end:])
    check(zlib.crc32(data[:-4]) & 0xffffffff == patch,"Invalid patch CRC")
    check(re.fullmatch(r"[a-fA-F0-9]{8}",s.get("base_crc32","")),"Trusted base CRC32 required")
    check(base==int(s["base_crc32"],16),"UPS base CRC mismatch")
    src,p=read_var(data,4,end)
    dst,p=read_var(data,p,end)
    check(0<src<=ROM_LIMIT and 0<dst<=ROM_LIMIT,"Invalid UPS ROM size")
    if s.get("source_size") is not None: check(src==s["source_size"],"UPS source size mismatch")
    if s.get("target_size") is not None: check(dst==s["target_size"],"UPS target size mismatch")
    offset=0
    while p<end:
        delta,p=read_var(data,p,end)
        offset+=delta
        check(offset<max(src,dst),"UPS offset out of bounds")
        stop=data.find(b"\0",p,end)
        check(stop>=0,"Unterminated UPS record")
        check(stop>p and offset+stop-p<=max(src,dst),"Invalid UPS XOR record")
        offset+=stop-p+1
        p=stop+1
    if s.get("target_crc32"): check(target==int(s["target_crc32"],16),"UPS target CRC mismatch")

def verify_ips(data,s):
    check(len(data)>=8 and data[:5]==b"PATCH","Not a standalone IPS patch")
    # IPS has no inherent source or target checksum.
    check(re.fullmatch(r"[a-fA-F0-9]{64}",s.get("expected_sha256","")),"Trusted IPS patch SHA-256 required")
    p=5
    while True:
        check(p+3<=len(data),"Missing IPS EOF")
        if data[p:p+3]==b"EOF":
            p+=3
            check(len(data)-p in (0,3),"Unexpected IPS trailer")
            if len(data)-p==3: check(0<int.from_bytes(data[p:],"big")<=ROM_LIMIT,"Invalid IPS output size")
            break
        offset=int.from_bytes(data[p:p+3],"big"); p+=3
        check(p+2<=len(data),"Truncated IPS length")
        count=int.from_bytes(data[p:p+2],"big"); p+=2
        if count:
            check(p+count<=len(data),"Truncated IPS data")
            p+=count
        else:
            check(p+3<=len(data),"Truncated IPS RLE")
            count=int.from_bytes(data[p:p+2],"big"); p+=3
            check(count>0,"Invalid IPS RLE")
        check(offset+count<=ROM_LIMIT,"IPS output limit exceeded")


# XDelta3 / VCDIFF (RFC 3284): structure validation without a commercial ROM.
# The runtime validates the reconstructed window Adler-32 with the actual base.
XDELTA_SUFFIXES=(".xdelta",".xdelta3",".vcdiff",".delta")
PATCH_SUFFIXES=(".ips",".bps",".ups")+XDELTA_SUFFIXES
def patch_format(filename):
    ext=Path(filename).suffix.lower()
    return "xdelta" if ext in XDELTA_SUFFIXES else ext[1:]
def verify_xdelta(data,s):
    check(re.fullmatch(r"[a-fA-F0-9]{64}",s.get("expected_sha256","")),"Trusted XDelta patch SHA-256 required")
    base_size=s.get("source_size")
    check(isinstance(base_size,int) and 0<base_size<=ROM_LIMIT,"Trusted XDelta base size required")
    def reader(buf):
        p=0
        def take(n):
            nonlocal p
            check(0<=n<=len(buf)-p,"Truncated XDelta section")
            out=buf[p:p+n];p+=n;return out
        def byte(): return take(1)[0]
        def num():
            v=0
            for _ in range(5):
                b=byte();v=v*128+(b&127)
                check(v<=ROM_LIMIT*4,"XDelta integer exceeds limit")
                if not b&128:return v
            raise ValueError("Invalid XDelta integer")
        def left():return len(buf)-p
        return take,byte,num,left
    take,byte,num,left=reader(memoryview(data))
    check(bytes(take(4))==bytes([214,195,196,0]),"Not an XDelta3/VCDIFF patch")
    header=byte()
    check(not header&~7,"Invalid XDelta header")
    if header&1:byte()
    check(not header&2,"Custom XDelta code table not supported by current browser engine")
    if header&4:take(num())
    table=[[(0,0,0)],[(1,0,0)]]+[[(1,n,0)] for n in range(1,18)]
    for mode in range(9):
        table.extend([[(2,0,mode)]]+[[(2,n,mode)] for n in range(4,19)])
    for mode in range(6):
        for add in range(1,5):
            for copy in range(4,7):table.append([(1,add,0),(2,copy,mode)])
    for mode in range(6,9):
        for add in range(1,5):table.append([(1,add,0),(2,4,mode)])
    for mode in range(9):table.append([(2,4,mode),(1,1,0)])
    total=0;windows=0
    while left():
        windows+=1;check(windows<=65536,"Too many XDelta windows")
        w=byte();check(not w&~7 and w&3!=3,"Invalid XDelta window indicator")
        sl=0
        if w&3:
            sl,off=num(),num();available=base_size if w&1 else total
            check(off<=available and sl<=available-off,"XDelta source segment out of bounds")
        dt,db,dn,remaining=reader(take(num()))
        size=dn();check(size<=ROM_LIMIT-total,"XDelta output exceeds limit")
        check(db()==0,"XDelta secondary compression requires compatible decoder")
        dl,il,al=dn(),dn(),dn()
        if w&4:dt(4)
        data_take,data_byte,_,data_left=reader(dt(dl))
        _,ib,in_,inst_left=reader(dt(il))
        _,ab,an,addr_left=reader(dt(al))
        check(not remaining(),"Unexpected XDelta window data")
        written=0;near=[0]*4;same=[0]*768;nearidx=0
        while inst_left():
            for kind,fixed,mode in table[ib()]:
                n=fixed or in_()
                check(0<n<=size-written,"Invalid XDelta instruction size")
                if kind==0:data_byte()
                elif kind==1:data_take(n)
                else:
                    if mode==0:address=an()
                    elif mode==1:address=sl+written-an()
                    elif mode<=5:address=near[mode-2]+an()
                    else:address=same[(mode-6)*256+ab()]
                    check(0<=address<sl+written,"Invalid XDelta COPY address")
                    near[nearidx]=address;nearidx=(nearidx+1)%4;same[address%768]=address
                written+=n
        check(written==size and not data_left() and not addr_left(),"Incomplete XDelta window")
        total+=size
    check(windows>0 and total>0,"Empty XDelta output")
    if s.get("target_size") is not None:check(total==s["target_size"],"XDelta target size mismatch")


# Compressed XDelta3 is accepted only after the browser-native decoder has
# passed its public codec tests. Recode a temporary copy for structural checks;
# the original authorized patch is the file stored and served to visitors.
def verify_xdelta_compatible(data,s):
    try:
        verify_xdelta(data,s)
        return
    except ValueError as exc:
        if str(exc)!="XDelta secondary compression requires compatible decoder":
            raise
        if not (s.get("source_verified") is True or s.get("allow_native_xdelta") is True):
            raise
    check(hashlib.sha256(data).hexdigest()==s.get("expected_sha256","").lower(),"Published XDelta SHA-256 mismatch")
    import subprocess, tempfile, resource
    try:
        release=json.loads(read_file({"url":"https://raw.githubusercontent.com/hp-fanprojects/patcher/main/vendor/native-release.json"},32768))
    except Exception as exc:
        raise ValueError("Native XDelta codec release not yet verified") from exc
    check(release.get("schema")==1 and re.fullmatch(r"[a-f0-9]{40}",release.get("commit","")) and re.fullmatch(r"[a-f0-9]{64}",release.get("sha256","")) and set(("none","lzma","djw","fgk")).issubset(release.get("verified_codecs",[])),"Native XDelta codec release not yet verified")
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE,(ROM_LIMIT,ROM_LIMIT))
        resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
        resource.setrlimit(resource.RLIMIT_CPU,(40,40))
    with tempfile.TemporaryDirectory() as d:
        src=Path(d)/"original.xdelta";dst=Path(d)/"validation.xdelta"
        src.write_bytes(data)
        try:
            subprocess.run(["xdelta3","recode","-D","-R","-S","none",str(src),str(dst)],check=True,timeout=60,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,preexec_fn=limits)
        except (OSError,subprocess.SubprocessError) as exc:
            raise ValueError("XDelta compressed section failed native structural validation") from exc
        check(dst.is_file() and 0<dst.stat().st_size<=ROM_LIMIT,"Invalid normalized XDelta size")
        normalized=dst.read_bytes()
        verify_xdelta(normalized,{**s,"expected_sha256":hashlib.sha256(normalized).hexdigest()})

def verify_patch(data,s):
    check(0<len(data)<=LIMIT,"Invalid patch size")
    fmt=s["format"]
    if fmt=="bps":
        digest=verify_bps(data,s)
    elif fmt=="ups":
        verify_ups(data,s)
        digest=hashlib.sha256(data).hexdigest()
    elif fmt=="ips":
        verify_ips(data,s)
        digest=hashlib.sha256(data).hexdigest()
    elif fmt=="xdelta":
        verify_xdelta_compatible(data,s)
        digest=hashlib.sha256(data).hexdigest()
    else:
        raise ValueError("Unsupported patch format; use BPS, UPS, IPS or XDelta")
    if s.get("expected_bytes") is not None: check(len(data)==s["expected_bytes"],"Unexpected patch size")
    if s.get("expected_sha256"): check(digest==s["expected_sha256"].lower(),"Patch SHA-256 mismatch")
    return digest

def original_path(folder, filename, fmt, allow_missing=False):
    check(isinstance(filename,str) and 0<len(filename)<=255 and filename not in (".","..") and "/" not in filename and "\\" not in filename and all(ord(ch)>=32 and ord(ch)!=127 for ch in filename),"Invalid original filename")
    p=folder/filename
    check(patch_format(p.name)==fmt and not p.is_symlink() and (p.is_file() or (allow_missing and not p.exists())),"Original patch missing or wrong format")
    check(p.resolve().parent==folder.resolve(),"Invalid patch path")
    return p

def resolve_patch(folder,edition,s,one=False):
    fmt=s["format"]
    if s.get("filename"):
        return original_path(folder,s["filename"],fmt,allow_missing=bool(s.get("url")))
    dst=folder/f"{edition}.{fmt}"
    if dst.exists() or s.get("url"): return dst
    if one and folder.is_dir():
        candidates=[p for p in folder.iterdir() if p.is_file() and not p.is_symlink() and patch_format(p.name)==fmt]
        if len(candidates)==1: return original_path(folder,candidates[0].name,fmt)
        check(len(candidates)==0,"Multiple patches: select original filename")
    return dst

def existing_patch(dst,s):
    # A local upload must already be in the canonical destination; no arbitrary filesystem path.
    if dst.exists():
        check(dst.is_file() and not dst.is_symlink() and 0<dst.stat().st_size<=LIMIT,"Invalid local patch")
        return dst.read_bytes()
    check(bool(s.get("url")),"Standalone patch not uploaded or URL not supplied")
    return read_file(s,LIMIT)

def compose_cover(j, slug, version, r):
    c=j["cover"]
    platform=j["platform"]
    family="GBC" if platform=="GB" else platform
    boxes={"GBA":(364,163,926,539),"GBC":(425,159,860,549),"NDS":(391,164,892,540)}
    ratios={"GBA":(3,2),"GBC":(10,9),"NDS":(4,3)}
    check(family in boxes,"Unknown cover platform")
    check(family=="GBA","Cover template geometry not yet approved for this platform")
    check(c.get("title_screen_verified") is True,"Original title screen not verified")
    template=ROOT/f"BASE-ROM-HACKS-{family}-CAPA-MIDIAS-HEYPIKACHU.webp"
    if "screenshot_index" in c:
        n=c["screenshot_index"]
        check(type(n) is int and 1<=n<=len(j.get("screenshots",[])),"Invalid title screen index")
        check(n<=len(r["screenshots"]),"Title screen import failed")
        source=ROOT/r["screenshots"][n-1]["path"]
    else:
        source=ROOT/c["local_path"]
        check(source.resolve().is_relative_to((ROOT/"screenshots"/slug/version).resolve()),"Title screen must belong to project/version")
    check(source.is_file() and not source.is_symlink(),"Missing title screen")
    check(template.is_file() and not template.is_symlink(),"Missing approved cover template")
    with Image.open(template) as im:
        check(im.size==(1280,768),"Invalid cover template size")
        base=im.convert("RGB")
    with Image.open(source) as im:
        w,h=ratios[family]
        check(im.width>0 and im.height>0 and abs(im.width*h-im.height*w)*100 <= im.height*w,"Title screen aspect ratio mismatch (>1%)")
        check(im.convert("RGBA").getchannel("A").getextrema()==(255,255),"Title screen must be opaque")
        src=im.convert("RGB")
    x0,y0,x1,y1=boxes[family]
    base.paste(src.resize((x1-x0,y1-y0),Image.Resampling.NEAREST),(x0,y0))
    dst=ROOT/f"{slug}-{version}-{family.lower()}-rom-hack-heypikachu.webp"
    buf=BytesIO()
    base.save(buf,"WEBP",lossless=True,method=6)
    data=buf.getvalue()
    if not dst.exists() or dst.read_bytes()!=data: write(dst,data)
    with Image.open(dst) as im:
        check(im.size==(1280,768) and im.format=="WEBP" and im.convert("RGB").tobytes()==base.tobytes(),"Cover verification failed")
    return {"path":str(dst.relative_to(ROOT)),"width":1280,"height":768,"source_width":src.width,"source_height":src.height,"geometry_verified":True,"sha256":hashlib.sha256(data).hexdigest(),"source_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"template_sha256":hashlib.sha256(template.read_bytes()).hexdigest(),"source_path":str(source.relative_to(ROOT)),"template_path":str(template.relative_to(ROOT))}
 
def stage():
    results=[]
    # Only reuse a completed import if its request and original assets are unchanged.
    # A missing or changed file always forces validation again.
    previous={}
    if OUT.exists():
        for old in json.loads(OUT.read_text()).get("projects",[]):
            previous[(old["slug"],old["version"],str(old["post_id"]))]=old
    for f in sorted(JOBS.glob("*.json")):
        request_bytes=f.read_bytes()
        j=json.loads(request_bytes); slug=ident(j["slug"]); version=ident(j["version"].replace(".","-"))
        fingerprint=hashlib.sha256(request_bytes).hexdigest()
        old=previous.get((slug,j["version"],str(j.get("post_id","staging"))))
        if old and not j.get("cover") and not any(x.get("auto_upload") for x in j.get("patches",[])) and not old.get("pending") and old.get("request_sha256")==fingerprint:
            files=old.get("patches",[])+old.get("screenshots",[])+old.get("tool_files",[])
            hashes=old.get("asset_sha256",{})
            if all((ROOT/x["path"]).is_file() and not (ROOT/x["path"]).is_symlink() and hashes.get(x["path"])==hashlib.sha256((ROOT/x["path"]).read_bytes()).hexdigest() for x in files):
                results.append(old)
                print("UNCHANGED:",slug,j["version"],flush=True)
                continue
        r={"slug":slug,"version":j["version"],"post_id":str(j.get("post_id","staging")),"screenshots":[],"patches":[],"tool_files":[],"pending":[],"request_sha256":fingerprint}
        for n,s in enumerate(j.get("screenshots",[]),1):
            if not public_screenshot(s):
                r["pending"].append(f"screenshot-{n}: public source missing or restricted"); continue
            try:
                shot_name=s.get("filename") or f"{n:02d}.webp"
                check(isinstance(shot_name,str) and re.fullmatch(r"[a-z0-9][a-z0-9-]*\.webp",shot_name),"Invalid screenshot filename")
                dst=ROOT/"screenshots"/slug/version/shot_name
                if dst.exists():
                    with Image.open(dst) as cached:
                        cached.load()
                        check(cached.format=="WEBP","Invalid cached image")
                        r["screenshots"].append({"path":str(dst.relative_to(ROOT)),"width":cached.width,"height":cached.height,"alt":s["alt"],"source_url":s["url"]})
                    continue
                raw=read_file(s,10*1024*1024)
                im=Image.open(BytesIO(raw))
                check(im.format in ("PNG","WEBP","JPEG") and im.width<=4096 and im.height<=4096,"Invalid image")
                im.load()
                dst.parent.mkdir(parents=True,exist_ok=True)
                im.save(dst,"WEBP",lossless=True)
                r["screenshots"].append({"path":str(dst.relative_to(ROOT)),"width":im.width,"height":im.height,"alt":s["alt"],"source_url":s["url"]})
            except Exception as e: r["pending"].append(f"screenshot-{n}: {e}")
        for s in j.get("patches",[]):
            edition=ident(s["edition_id"])
            if not approved(s):
                r["pending"].append(f"{edition}: approval/source pending"); continue
            try:
                if s.get("auto_upload") and not s.get("format"):
                    folder=ROOT/"patches"/slug/version
                    candidates=[p for p in folder.iterdir() if p.is_file() and not p.is_symlink() and patch_format(p.name) in ("bps","ups","ips","xdelta")] if folder.is_dir() else []
                    if s.get("filename"): candidates=[p for p in candidates if p.name==s["filename"]]
                    if not candidates:
                        r["pending"].append(f"{edition}: awaiting upload")
                        continue
                    check(len(candidates)==1 and (len(j.get("patches",[]))==1 or bool(s.get("filename"))),"Ambiguous local uploads: distinguish editions by original filename")
                    s={**s,"format":patch_format(candidates[0].name),"filename":candidates[0].name}
                check(s["format"] in ("bps","ups","ips","xdelta"),"Unsupported patch format")
                check(re.fullmatch(r"[a-fA-F0-9]{64}",s.get("base_sha256","")),"Trusted base SHA-256 required")
                check(j["platform"] in ("GB","GBC","GBA","NDS"),"Unknown base platform")
                dst=resolve_patch(ROOT/"patches"/slug/version,edition,s,len(j.get("patches",[]))==1)
                if s.get("auto_upload"):
                    check(not s.get("url"),"Auto-upload requires a local original patch")
                    if not dst.exists():
                        r["pending"].append(f"{edition}: awaiting upload")
                        continue
                data=existing_patch(dst,s)
                opts=dict(s)
                if s.get("auto_upload"):
                    opts.setdefault("expected_sha256",hashlib.sha256(data).hexdigest())
                digest=verify_patch(data,opts)
                if not dst.exists(): write(dst,data)
                r["patches"].append({"path":str(dst.relative_to(ROOT)),"edition_id":edition,"version":j["version"],"platform":j["platform"],"format":s["format"],"base_sha256":(s.get("base_sha256") or "").lower(),"patch_sha256":digest,"source_url":s.get("release_page") or s.get("url") or s.get("permission_reference"),"source_verified":True,"redistribution_approved":True,"current":s.get("current",True),"base_name":s.get("base_name"),"language":s.get("language"),"edition":s.get("edition_name")})
            except Exception as e: r["pending"].append(f"{edition}: {e}")

        for s in j.get("tool_files",[]):
            # Arquivos de dados de ferramentas do site (ex.: criador que usa
            # varias ROMs do leitor). Baixa da fonte, confere os hashes e,
            # quando pedido, converte BPS em LZMA para BPS em gzip, formato
            # que o navegador abre sem biblioteca externa.
            nome=s.get("path","")
            if not approved(s):
                r["pending"].append(f"tool:{nome}: approval/source pending"); continue
            try:
                check(isinstance(nome,str) and re.fullmatch(r"tools/[a-z0-9][a-z0-9/_.-]*",nome) and ".." not in nome,"Invalid tool file path")
                dst=ROOT/nome
                check(dst.resolve().is_relative_to((ROOT/"tools").resolve()),"Invalid tool file path")
                if dst.exists():
                    data=dst.read_bytes()
                    check(hashlib.sha256(data).hexdigest()==s["expected_output_sha256"],"Existing tool file hash mismatch")
                    check(len(data)==s["expected_output_bytes"],"Existing tool file size mismatch")
                    r["tool_files"].append({"path":nome,"bytes":len(data),"sha256":s["expected_output_sha256"],"source_url":s.get("release_page") or s.get("url")})
                    continue
                raw=read_file(s,LIMIT)
                check(len(raw)==s["expected_bytes"],"Unexpected tool file size")
                check(hashlib.sha256(raw).hexdigest()==s["expected_sha256"],"Tool file SHA-256 mismatch")
                if s.get("transform")=="lzma-bps-to-gzip":
                    bps=lzma.decompress(raw,format=lzma.FORMAT_ALONE)
                    check(len(bps)>=16 and bps[:4]==b"BPS1","Not a standalone BPS patch")
                    check(zlib.crc32(bps[:-4])&0xffffffff==struct.unpack("<I",bps[-4:])[0],"Invalid patch CRC")
                    data=gzip.compress(bps,compresslevel=9,mtime=0)
                else:
                    check(not s.get("transform"),"Unsupported tool file transform")
                    data=raw
                check(len(data)==s["expected_output_bytes"],"Unexpected tool output size")
                check(hashlib.sha256(data).hexdigest()==s["expected_output_sha256"],"Tool output SHA-256 mismatch")
                write(dst,data)
                r["tool_files"].append({"path":nome,"bytes":len(data),"sha256":s["expected_output_sha256"],"source_url":s.get("release_page") or s.get("url")})
            except Exception as e: r["pending"].append(f"tool:{nome}: {e}")
        if j.get("cover"):
            try: r["cover"]=compose_cover(j,slug,version,r)
            except Exception as e: r["pending"].append(f"cover: {e}")
        r["asset_sha256"]={x["path"]:hashlib.sha256((ROOT/x["path"]).read_bytes()).hexdigest() for x in r["patches"]+r["screenshots"]+r["tool_files"]+([r["cover"]] if r.get("cover") else [])}
        results.append(r)
    write_json(OUT,{"schema":1,"projects":results})
def register(commit):
    check(re.fullmatch(r"[a-f0-9]{40}",commit),"Pinned Git commit required")
    manifest=json.loads(REG.read_text())
    projects=manifest.setdefault("projects",{})
    for r in json.loads(OUT.read_text())["projects"]:
        if not r["patches"]: continue
        post_id=r["post_id"]
        numeric=bool(re.fullmatch(r"[1-9][0-9]{0,23}",post_id))
        slug=ident(r["slug"])
        old=manifest["posts"].get(post_id,{"editions":[]}) if numeric else projects.get(slug,{"editions":[]})
        entries={(x["edition_id"],x["version"]):x for x in old.get("editions",[])}
        for x in r["patches"]:
            if not re.fullmatch(r"[a-f0-9]{64}",x.get("base_sha256","")): continue
            path=x["path"]
            row={k:v for k,v in x.items() if k!="path"}
            prior=entries.get((row["edition_id"],row["version"]))
            suffix="/"+quote(path,safe="/")
            if prior and prior.get("patch_sha256")==row["patch_sha256"] and prior.get("patch_url","").startswith("https://raw.githubusercontent.com/hp-fanprojects/assets/") and prior["patch_url"].endswith(suffix):
                row["patch_url"]=prior["patch_url"]
            else:
                row["patch_url"]="https://raw.githubusercontent.com/hp-fanprojects/assets/"+commit+suffix
            if row["current"]:
                for prev in entries.values():
                    if prev["edition_id"]==row["edition_id"]: prev["current"]=False
            entries[(row["edition_id"],row["version"])]=row
        if numeric: manifest["posts"][post_id]={"editions":list(entries.values())}
        slug_entries={(x["edition_id"],x["version"]):x for x in projects.get(slug,{}).get("editions",[])}
        for x in r["patches"]:
            key=(x["edition_id"],x["version"])
            if key in entries:
                if entries[key].get("current"):
                    for prev in slug_entries.values():
                        if prev["edition_id"]==key[0]: prev["current"]=False
                slug_entries[key]=dict(entries[key])
        projects[slug]={"editions":list(slug_entries.values())}
    write_json(REG,manifest)
if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="stage": stage()
    elif len(sys.argv)==3 and sys.argv[1]=="register": register(sys.argv[2])
    else: raise SystemExit("usage: ingest_assets.py stage | register <commit>")
