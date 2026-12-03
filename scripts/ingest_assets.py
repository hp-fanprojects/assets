"""Import publicly distributed project screenshots and verified standalone BPS patches.
Run in a checkout of hp-fanprojects/assets. No ROM files, no hidden endpoints.
"""
import hashlib, json, os, re, struct, sys, zlib
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse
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
def stage():
    results=[]
    for f in sorted(JOBS.glob("*.json")):
        j=json.loads(f.read_text()); slug=ident(j["slug"]); version=ident(j["version"].replace(".","-"))
        r={"slug":slug,"version":j["version"],"post_id":str(j["post_id"]),"screenshots":[],"patches":[],"pending":[]}
        for n,s in enumerate(j.get("screenshots",[]),1):
            if not public_screenshot(s):
                r["pending"].append(f"screenshot-{n}: public source missing or restricted"); continue
            try:
                dst=ROOT/"screenshots"/slug/version/f"{n:02d}.webp"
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
                dst=ROOT/"screenshots"/slug/version/f"{n:02d}.webp"
                dst.parent.mkdir(parents=True,exist_ok=True)
                im.save(dst,"WEBP",lossless=True)
                r["screenshots"].append({"path":str(dst.relative_to(ROOT)),"width":im.width,"height":im.height,"alt":s["alt"],"source_url":s["url"]})
            except Exception as e: r["pending"].append(f"screenshot-{n}: {e}")
        for s in j.get("patches",[]):
            edition=ident(s["edition_id"])
            if not approved(s):
                r["pending"].append(f"{edition}: approval/source pending"); continue
            try:
                check(s["format"]=="bps","Only BPS supported by this importer")
                check(re.fullmatch(r"[a-fA-F0-9]{64}",s.get("base_sha256","")),"Trusted base SHA-256 required")
                check(j["platform"] in ("GB","GBC","GBA","NDS"),"Unknown base platform")
                dst=ROOT/"patches"/slug/version/f"{edition}.bps"
                data=dst.read_bytes() if dst.exists() else read_file(s,LIMIT)
                digest=verify_bps(data,s)
                write(dst,data)
                r["patches"].append({"path":str(dst.relative_to(ROOT)),"edition_id":edition,"version":j["version"],"platform":j["platform"],"format":"bps","base_sha256":(s.get("base_sha256") or "").lower(),"patch_sha256":digest,"source_url":s.get("release_page") or s["url"],"source_verified":True,"redistribution_approved":True,"current":s.get("current",True),"base_name":s.get("base_name"),"language":s.get("language"),"edition":s.get("edition_name")})
            except Exception as e: r["pending"].append(f"{edition}: {e}")
        results.append(r)
    write_json(OUT,{"schema":1,"projects":results})
def register(commit):
    check(re.fullmatch(r"[a-f0-9]{40}",commit),"Pinned Git commit required")
    manifest=json.loads(REG.read_text())
    for r in json.loads(OUT.read_text())["projects"]:
        if not r["patches"]: continue
        post_id=r["post_id"]
        if not re.fullmatch(r"[1-9][0-9]{0,23}",post_id): continue  # staging before draft creation
        old=manifest["posts"].get(post_id,{"editions":[]})
        entries={(x["edition_id"],x["version"]):x for x in old.get("editions",[])}
        for x in r["patches"]:
            if not re.fullmatch(r"[a-f0-9]{64}",x.get("base_sha256","")): continue
            path=x["path"]
            row={k:v for k,v in x.items() if k!="path"}
            row["patch_url"]="https://raw.githubusercontent.com/hp-fanprojects/assets/"+commit+"/"+path
            if row["current"]:
                for prev in entries.values():
                    if prev["edition_id"]==row["edition_id"]: prev["current"]=False
            entries[(row["edition_id"],row["version"])]=row
        manifest["posts"][post_id]={"editions":list(entries.values())}
    write_json(REG,manifest)
if __name__=="__main__":
    if len(sys.argv)==2 and sys.argv[1]=="stage": stage()
    elif len(sys.argv)==3 and sys.argv[1]=="register": register(sys.argv[2])
    else: raise SystemExit("usage: ingest_assets.py stage | register <commit>")
