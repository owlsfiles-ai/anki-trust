import zipfile,io,sqlite3,sys,pathlib,tempfile,os
sys.path.insert(0,str(pathlib.Path(__file__).parent))
import deck_trust_check as d
# duplicate entry first evil
with tempfile.TemporaryDirectory() as td:
 p=os.path.join(td,"x.apkg")
 with zipfile.ZipFile(p,"w") as z:
  z.writestr("collection.anki2",b"clean"); z.writestr("collection.anki2",b"<iframe src=x>")
 r=d.check(p); assert any("iframe" in x["indicator"] for x in r["findings"]),r
 # decks table payload
 con=sqlite3.connect(":memory:"); con.execute("create table notes(flds text,tags text)"); con.execute("insert into notes values('clean','x')"); con.execute("create table decks(common text)"); con.execute("insert into decks values('<iframe>')"); data=con.serialize()
 with zipfile.ZipFile(p,"w") as z: z.writestr("collection.anki2",data)
 r=d.check(p); assert any("iframe" in x["indicator"] for x in r["findings"]),r
f=[]; d.check_filename("evil.exe ",f); assert f
f=[]; d.check_filename("l'amour.mp3",f); assert not any("shell" in x["indicator"] for x in f),f
print("anki regressions ok")
