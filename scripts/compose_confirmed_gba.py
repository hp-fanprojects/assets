from PIL import Image
from pathlib import Path
import json
root=Path(__file__).resolve().parents[1]
# Confirmed original title screen from the developer's repository.
slug="pokemon-firered-reignited-leafgreen-regrown"
version="v2-19-5"
template=root/"BASE-ROM-HACKS-GBA-CAPA-MIDIAS-HEYPIKACHU.webp"
title=root/"screenshots"/slug/version/"01.webp"
out=root/"covers"/slug/(slug+"-v2-19-5-gba-rom-hack-heypikachu.webp")
base=Image.open(template).convert("RGB")
src=Image.open(title)
assert base.size==(1280,768)
assert src.size==(240,160)
if "A" in src.getbands(): assert src.getchannel("A").getextrema()==(255,255)
base.paste(src.convert("RGB").resize((562,376),Image.Resampling.NEAREST),(364,163))
out.parent.mkdir(parents=True,exist_ok=True)
base.save(out,"WEBP",lossless=True,method=6)
with Image.open(out) as im: assert im.size==(1280,768)
print(out.relative_to(root))
