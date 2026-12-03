"""Synthetic patch fixtures; no game files are used."""
import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
import ingest_assets as a

def crc(x): return zlib.crc32(x)&0xffffffff
def trailer(prefix,base,target):
    b=prefix+struct.pack("<II",crc(base),crc(target))
    return b+struct.pack("<I",crc(b))

BASE=b"abcd"
TARGET=b"axcd"
UPS=trailer(b"UPS1"+bytes([0x84,0x84,0x81,ord("b")^ord("x"),0]),BASE,TARGET)
BPS=trailer(b"BPS1"+bytes([0x84,0x84,0x80,0x80,0x81,ord("x"),0x84]),BASE,TARGET)
IPS=b"PATCH"+bytes([0,0,1,0,1,ord("x")])+b"EOF"
def job(fmt,data):
    return {"format":fmt,"base_crc32":f"{crc(BASE):08x}","target_crc32":f"{crc(TARGET):08x}","expected_sha256":hashlib.sha256(data).hexdigest(),"expected_bytes":len(data),"source_size":4,"target_size":4}

class Patches(unittest.TestCase):
    def test_formats(self):
        for fmt,data in (("ups",UPS),("bps",BPS),("ips",IPS)):
            self.assertEqual(a.verify_patch(data,job(fmt,data)),hashlib.sha256(data).hexdigest())
    def test_wrong_magic(self):
        for fmt in ("ups","bps","ips"):
            with self.assertRaises(ValueError): a.verify_patch(b"not-a-patch",job(fmt,b"not-a-patch"))
    def test_ups_crc(self):
        bad=UPS[:-1]+bytes([UPS[-1]^1])
        with self.assertRaises(ValueError): a.verify_patch(bad,job("ups",bad))
    def test_ups_base(self):
        with self.assertRaises(ValueError): a.verify_patch(UPS,{**job("ups",UPS),"base_crc32":"00000000"})
    def test_ups_structure(self):
        bad=trailer(b"UPS1"+bytes([0x84,0x84,0x81,ord("b")^ord("x")]),BASE,TARGET)
        with self.assertRaises(ValueError): a.verify_patch(bad,job("ups",bad))
    def test_ips_missing_sha(self):
        with self.assertRaises(ValueError): a.verify_patch(IPS,{**job("ips",IPS),"expected_sha256":""})
    def test_ips_truncated(self):
        bad=IPS[:-3]
        with self.assertRaises(ValueError): a.verify_patch(bad,job("ips",bad))
    def test_wrong_sha(self):
        for fmt,data in (("ups",UPS),("bps",BPS),("ips",IPS)):
            with self.assertRaises(ValueError): a.verify_patch(data,{**job(fmt,data),"expected_sha256":"0"*64})
    def test_local_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"english.ups"
            p.write_bytes(UPS)
            self.assertEqual(a.existing_patch(p,{}),UPS)
            with self.assertRaises(ValueError): a.existing_patch(Path(d)/"missing.ups",{})


class XDelta(unittest.TestCase):
    def test_xdelta(self):
        raw=bytes([214,195,196,0,0,1,4,0,8,5,0,1,1,1,9,163,0])
        opts={**job("xdelta",raw),"target_size":5}
        self.assertEqual(a.verify_patch(raw,opts),hashlib.sha256(raw).hexdigest())
        with self.assertRaises(ValueError):a.verify_patch(raw,{**opts,"source_size":3})
        with self.assertRaises(ValueError):a.verify_patch(raw,{**opts,"expected_sha256":""})
        bad=raw[:-1]
        with self.assertRaises(ValueError):a.verify_patch(bad,{**opts,"expected_sha256":hashlib.sha256(bad).hexdigest(),"expected_bytes":len(bad)})
        bad=bytearray(raw);bad[10]=1
        with self.assertRaises(ValueError):a.verify_patch(bytes(bad),{**opts,"expected_sha256":hashlib.sha256(bad).hexdigest()})
        self.assertEqual(a.patch_format("game.vcdiff"),"xdelta")
        self.assertEqual(a.patch_format("game.xdelta3"),"xdelta")
class NamedDownload(unittest.TestCase):
    def test_named_remote_patch(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"new-version"
            p=a.resolve_patch(folder,"english",{"format":"bps","filename":"Game-v1.2.bps","url":"https://example.invalid/Game-v1.2.bps"},True)
            self.assertEqual(p,folder/"Game-v1.2.bps")
            with self.assertRaises(ValueError):
                a.resolve_patch(folder,"english",{"format":"bps","filename":"Game-v1.2.bps"},True)
            for name in ("../escape.bps","Game.ips","a/b.bps"):
                with self.assertRaises(ValueError):
                    a.resolve_patch(folder,"english",{"format":"bps","filename":name,"url":"https://example.invalid/patch"},True)
if __name__=="__main__": unittest.main()
