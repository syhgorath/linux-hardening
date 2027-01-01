#!/usr/bin/env python3
"""Proxmox sanal makinesi: okuma, açma ve kurulumu tamamlama (sahte pvesh/pvesm/qm/genisoimage/openssl; sunucuya bağlanmaz, VM açmaz)."""
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lib  # noqa: E402
from lib import check_eq as check  # noqa: E402

SCRIPT = (ROOT / "roles/hardening_vm/files/sanal_makine.py").read_text(encoding="utf-8")
PAROLA, OZET, PUB = "Gizli'{{ 1 }}\"parola", "$6$tuz$ozetozet", "ssh-ed25519 " + "A" * 68
FAKE = r'''#!/usr/bin/env python3
import json, os, re, shlex, shutil, sys
b, me, a = os.environ["B"], os.path.basename(sys.argv[0]), sys.argv[1:]
s = json.load(open(b + "/durum")); V = s["vm"]
open(b + "/cagri", "a").write(me + " " + shlex.join(a) + "\n")
def bit(x=None, rc=0):
    json.dump(s, open(b + "/durum", "w"))
    if x is not None: print(x if isinstance(x, str) else json.dumps(x))
    sys.exit(rc)
def ol(m): sys.stderr.write("uzun satir\n" + m + "\n"); bit(rc=2)
if me in s["bozuk"] or " ".join([me] + a[:1]) in s["bozuk"]: ol("bozuldu")
if me == "openssl":
    open(b + "/openssl", "w").write(sys.stdin.read()); bit("$6$tuz$ozetozet")
if me == "genisoimage":
    shutil.copytree(a[-1], b + "/icerik", dirs_exist_ok=True); open(a[a.index("-o") + 1], "w").write("ISO"); bit()
if me == "pvesm": bit(b + "/iso/" + a[1].split("/")[1])
if me == "pvesh":
    p = a[1]
    if p == "/cluster/nextid":
        if "--vmid" in a: bit(rc=2 if a[a.index("--vmid") + 1] in V else 0)
        bit(105)
    if p.endswith("/storage"): bit(s["depo"])
    if p.endswith("/content"): bit([{"volid": i} for i in s["iso"] if i.startswith(p.split("/")[4] + ":")])
    if p.endswith("/network"): bit([{"iface": i} for i in s["ag"]])
    if p.endswith("/qemu"): bit([{"vmid": int(n), "name": v.get("name", ""), "tags": v.get("tags", ""), "status": v["status"], **({"template": 1} if v.get("template") else {})} for n, v in V.items()])
    if p.endswith("/config"): bit({k: x for k, x in V[p.split("/")[4]].items() if k not in ("status", "kurulu")})
if me == "qm":
    n = a[2] if a[0] == "guest" else a[1]
    if a[0] == "create":
        V[n] = {"status": "stopped", **{a[i][2:]: a[i + 1] for i in range(2, len(a), 2)}}; bit()
    if a[0] == "start": V[n]["status"] = "running"; bit()
    if a[0] == "status": bit("status: " + V[n]["status"])
    if a[0] == "set": V[n].update({a[i][2:]: a[i + 1] for i in range(2, len(a), 2)}); bit()
    if a[0] == "agent": bit(rc=0 if V[n]["status"] == "running" and V[n].get("kurulu") else 2)
    if a[:2] == ["guest", "cmd"]: bit(s["ip"])
    if a[:2] == ["guest", "exec"]:
        k = a[a.index("--") + 1]
        out = s["icerde"].get(k)
        bit({"exitcode": 0 if out is not None else 1, "exited": 1, "out-data": out or ""})
ol("beklenmeyen: " + me + " " + shlex.join(a))
'''
SPEC = "no=105 ad=web1 kullanici=ayse tur=docker cekirdek=2 bellek=4 disk=80 depo=local-lvm iso=local:iso/ubuntu-26.04-live-server-amd64.iso ag=vmbr0 root=20 var=35 log=5 audit=3 vartmp=2 home=5 swap=2"
GIB = 1024 ** 3


def lsblk(**x):
    m = {"/boot/efi": 1, "/boot": 2, "/": 20, "/var": 35, "/var/log": 5, "/var/log/audit": 3, "/var/tmp": 2, "/home": 5, "[SWAP]": 2, **x}
    return 'SIZE="1" MOUNTPOINT=""\n' + "".join('SIZE="%d" MOUNTPOINT="%s"\n' % (g * GIB, y) for y, g in m.items())


with tempfile.TemporaryDirectory() as tmp:
    b = Path(tmp).resolve()
    for d in ("bin", "etc/pve", "dev", "proc"):
        (b / d).mkdir(parents=True)
    for n in ("pvesh", "pvesm", "qm", "genisoimage", "openssl"):
        (b / "bin" / n).write_text(FAKE.replace("/usr/bin/env python3", sys.executable), encoding="utf-8")
        (b / "bin" / n).chmod(0o755)
    (b / "proc/meminfo").write_text("MemTotal:       16000000 kB\n")
    (b / "proc/cpuinfo").write_text("processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n")
    env = {**os.environ, "B": str(b), "SANAL_MAKINE_ROOT": str(b), "SANAL_MAKINE_DUGUM": "pve", "SANAL_MAKINE_BEKLE": "0", "TMPDIR": str(b), "PATH": f"{b / 'bin'}:/usr/bin:/bin"}

    def setup(**kw):
        shutil.rmtree(b / "iso", ignore_errors=True)
        shutil.rmtree(b / "icerik", ignore_errors=True)
        (b / "iso").mkdir()
        (b / "dev/kvm").touch()
        (b / "etc/pve/corosync.conf").unlink(missing_ok=True)
        (b / "cagri").write_text("")
        s = {"vm": {"101": {"status": "running", "name": "eski", "tags": "x"}, "900": {"status": "stopped", "name": "kalip", "template": 1}},
             "depo": [{"storage": "local", "active": 1, "content": "iso,vztmpl", "avail": 9 * GIB, "total": 20 * GIB}, {"storage": "local-lvm", "active": 1, "content": "images,rootdir", "avail": 200 * GIB, "total": 300 * GIB},
                      {"storage": "nfs", "active": 0, "content": "images,iso", "avail": 900 * GIB, "total": 900 * GIB}],
             "iso": ["local:iso/ubuntu-26.04-live-server-amd64.iso", "local:iso/debian-13.iso", "local:iso/ubuntu-26.04-desktop-amd64.iso"], "ag": ["vmbr0"], "bozuk": [],
             "ip": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]}, {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1", "ip-address-type": "ipv4"}]},
                    {"name": "ens18", "ip-addresses": [{"ip-address": "fe80::1", "ip-address-type": "ipv6"}, {"ip-address": "192.0.2.7", "ip-address-type": "ipv4"}]}],
             "icerde": {"lsblk": lsblk(), "sshd": "port 22\npasswordauthentication no\n", "systemctl": "", "cat": "ssh-ed25519 " + "A" * 68 + " root@web1\n"}}
        s.update(kw)
        (b / "durum").write_text(json.dumps(s))

    state = lambda: json.loads((b / "durum").read_text())  # noqa: E731
    calls = lambda: (b / "cagri").read_text()  # noqa: E731

    def degis(**kw):
        (b / "durum").write_text(json.dumps({**state(), **kw}))

    def run(is_, **kw):
        i = {"is": is_, "istek": SPEC, "anahtar": PUB, "parola": PAROLA, "no": "105", **kw}
        p = subprocess.run([sys.executable, "-I", "-"], input="ISTEK = " + json.dumps(json.dumps(i)) + "\n" + SCRIPT, capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def degistirdi():
        return [c for c in calls().splitlines() if re.match(r"qm (create|start|set|destroy|stop)", c)] + [str(f.name) for f in (b / "iso").iterdir()]

    print("-- okuma")
    setup()
    rc, out, err = run("oku")
    rows = [r.split("\t") for r in out.splitlines()]
    check("okuma çalışır, her satır 7 alan", (0, {7}, ""), (rc, {len(r) for r in rows}, err))
    check("etkin olmayan depo ve Ubuntu Server olmayan ISO listelenmez", ([["local-lvm", "200", "300"]], ["local:iso/ubuntu-26.04-live-server-amd64.iso"], ["vmbr0"]),
          ([r[1:4] for r in rows if r[0] == "depo"], [r[1] for r in rows if r[0] == "iso"], [r[1] for r in rows if r[0] == "ag"]))
    check("sınırlar ve sıradaki numara", {"kvm": "1", "kume": "0", "cekirdek": "4", "bellek": "15", "sonraki": "105"}, {r[1]: r[2] for r in rows if r[0] == "meta" and r[1] != "okundu"})
    check("kalıp listelenmez, başkasının VM'i yabancıdır", [["vm", "eski", "101", "", "running", "yabanci", ""]], [r for r in rows if r[0] == "vm"])
    check("okuma hiçbir şey değiştirmez", [], degistirdi())

    print("-- açma")
    setup()
    rc, out, err = run("denetle")
    check("denetim yalnız gösterir", (0, True, []), (rc, "/var 35" in out and "boş 5" in out, degistirdi()))
    rc, out, err = run("kur")
    v = state()["vm"].get("105", {})
    check("VM açılır ve başlar", (0, "running", "web1", "keylab-vm", "4096", "local-lvm:80,discard=on,iothread=1", "local:iso/keylab-ayar-105.iso,media=cdrom", "order=scsi0;ide2"),
          (rc, v.get("status"), v.get("name"), v.get("tags"), v.get("memory"), v.get("scsi0"), v.get("ide3"), v.get("boot")))
    check("ayar ISO'su yalnız root'a açık", 0o600, (b / "iso/keylab-ayar-105.iso").stat().st_mode & 0o777)
    check("geçici klasör silinir", [], [p.name for p in b.glob("keylab-vm.*")])
    check("parola yalnız openssl'in stdin'inde", (PAROLA + "\n", False, False), ((b / "openssl").read_text(), PAROLA in calls(), PAROLA in out + err))
    check("parola özeti komut satırında ve çıktıda yok", (False, False), (OZET in calls(), OZET in out + err))
    ud = (b / "icerik/user-data").read_text()
    ai = lib.yaml.safe_load(ud)["autoinstall"]
    check("ayar dosyası", ("#cloud-config", {"hostname": "web1", "username": "ayse", "password": OZET}, {"install-server": True, "allow-pw": False, "authorized-keys": [PUB]}, "poweroff", {"size": 0}),
          (ud.split("\n")[0], ai["identity"], ai["ssh"], ai["shutdown"], ai["storage"]["swap"]))
    c = ai["storage"]["config"]
    lv = {x["name"]: x["size"] for x in c if x["type"] == "lvm_partition"}
    check("LVM boyutları istekle aynı", {"root": "20G", "var": "35G", "log": "5G", "audit": "3G", "vartmp": "2G", "home": "5G", "swap": "2G"}, lv)
    yollar = [x["path"] for x in c if x["type"] == "mount"]
    check("üst dizin önce bağlanır", True, all(yollar.index(u) < i for i, y in enumerate(yollar) for u in yollar if y and u and u != y and y.startswith(u.rstrip("/") + "/")))
    ids = set()
    for x in c:                                                                     # her başvuru önceden tanımlı
        for k in ("device", "volume", "volgroup"):
            if k in x:
                check(f"başvuru {x['id']}", True, x[k] in ids)
        ids.add(x["id"])
    check("ikinci deneme dolu numarada durur", (1, True), (run("kur")[0], "dolu" in run("kur", istek=SPEC.replace("ad=web1", "ad=web2"))[2]))

    print("-- reddedilenler (hiçbir şey yazılmaz)")
    S = SPEC.replace
    for ad, kw, st, bekle in [
        ("eksik alan", {"istek": S("tur=docker ", "")}, {}, "eksik"), ("bilinmeyen alan", {"istek": SPEC + " x=1"}, {}, "anlaşılamadı"), ("yinelenen alan", {"istek": SPEC + " no=106"}, {}, "anlaşılamadı"),
        ("kötü ad", {"istek": S("web1", "Web_1")}, {}, "VM adı"), ("ad seçenek olamaz", {"istek": S("web1", "--x")}, {}, "VM adı"), ("root", {"istek": S("ayse", "root")}, {}, "kullanıcı adı"), ("ISO yolu", {"istek": S("local:iso/", "local:iso/../")}, {}, "geçersiz"),
        ("depo enjeksiyonu", {"istek": S("local-lvm", "local-lvm,x")}, {}, "geçersiz"), ("küçük kök", {"istek": S("root=20", "root=9")}, {}, "en az 10"), ("taşan bölümler", {"istek": S("var=35", "var=40")}, {}, "sığmıyor"),
        ("küçük disk", {"istek": S("disk=80", "disk=59")}, {}, "60 ile"), ("az bellek", {"istek": S("bellek=4", "bellek=1")}, {}, "en az 2"), ("fazla bellek", {"istek": S("bellek=4", "bellek=64")}, {}, "15 GB"), ("fazla çekirdek", {"istek": S("cekirdek=2", "cekirdek=5")}, {}, "4 işlemci"),
        ("özel anahtar", {"anahtar": "-----BEGIN OPENSSH " + "PRIVATE KEY-----"}, {}, "geçersiz"), ("açıklamalı anahtar", {"anahtar": PUB + " ayse@pc"}, {}, "geçersiz"), ("iki satır anahtar", {"anahtar": PUB + "\n" + PUB}, {}, "geçersiz"),
        ("kısa parola", {"parola": "kisa"}, {}, "12 karakter"), ("boş parola", {"parola": ""}, {}, "12 karakter"), ("satır sonlu parola", {"parola": "a" * 12 + "\nb"}, {}, "Parola"),
        ("var olan ad", {"istek": S("web1", "eski")}, {}, "zaten var"), ("dolu numara", {"istek": S("no=105", "no=101")}, {}, "dolu"), ("olmayan ISO", {}, {"iso": []}, "bulunamadı"), ("olmayan köprü", {}, {"ag": []}, "köprüsü yok"),
        ("dolu depo", {}, {"depo": [{"storage": "local", "active": 1, "content": "iso"}, {"storage": "local-lvm", "active": 1, "content": "images", "avail": 80 * GIB}]}, "boş yer yok"),
        ("bozuk pvesh", {}, {"bozuk": ["pvesh"]}, "bozuldu"), ("openssl", {}, {"bozuk": ["openssl"]}, "özeti üretilemedi"), ("genisoimage", {}, {"bozuk": ["genisoimage"]}, "üretilemedi"),
    ]:
        setup(**st)
        rc, out, err = run("kur", **kw)
        check(ad, (1, True, []), (rc, bekle in err and "Traceback" not in err, degistirdi()))
    for ad, hazirla, bekle in [("KVM yok", lambda: (b / "dev/kvm").unlink(), "sanallaştırması"), ("küme", (b / "etc/pve/corosync.conf").touch, "kümenin"), ("ayar ISO'su var", lambda: (b / "iso/keylab-ayar-105.iso").write_text("eski"), "üstüne yazılmadı")]:
        setup()
        hazirla()
        rc, out, err = run("kur")
        check(ad, (1, True, False), (rc, bekle in err, "qm create" in calls()))
    check("var olan ayar ISO'su korunur", "eski", (b / "iso/keylab-ayar-105.iso").read_text())
    setup(bozuk=["qm create"])
    rc, out, err = run("kur")
    check("VM açılamazsa ayar ISO'su kalmaz", (1, True, []), (rc, "bozuldu" in err, [f.name for f in (b / "iso").iterdir()]))
    setup(bozuk=["qm start"])
    rc, out, err = run("kur")
    check("başlamazsa söylenir, VM silinmez", (1, True, True), (rc, "başlatılamadı" in err, "105" in state()["vm"]))

    print("-- tamamlama")

    def kurulu(x=None, vmx=None, **kw):
        setup(**kw)
        run("kur")
        s = state()
        s["vm"]["105"].update({"status": "stopped", "kurulu": True, **(vmx or {})})
        s["icerde"].update(x or {})
        degis(**s)
        (b / "cagri").write_text("")

    vm = lambda: [r.split("\t") for r in run("oku")[1].splitlines() if r.startswith(("vm\tweb1", "kontrol", "parmakizi", "anahtar"))]  # noqa: E731
    kurulu()
    check("kapalı ve ayar ISO'su takılı: tamamlanacak", ["vm", "web1", "105", "ayse", "stopped", "tamamla", ""], vm()[0])
    rc, out, err = run("bitir")
    v = state()["vm"]["105"]
    check("açılır, ISO'lar çıkar, ayar ISO'su silinir", (0, "running", "none,media=cdrom", "none,media=cdrom", []), (rc, v["status"], v["ide2"], v["ide3"], [f.name for f in (b / "iso").iterdir()]))
    r = vm()
    check("hazır: docker0 değil gerçek adres", ["vm", "web1", "105", "ayse", "running", "hazir", "192.0.2.7"], r[0])
    check("parmak izi ve kontroller", (True, [["bolumler", "tamam"], ["ssh_parola", "tamam"], ["servisler", "tamam"]]), (r[1][0] == "anahtar" and r[2][0] == "parmakizi" and r[1][2] == r[2][2] and len(r[1][2]) == 50, [x[2:4] for x in r[3:]]))
    check("ikinci kez zararsız", (0, False), (run("bitir")[0], "qm set" in calls().split("qm agent")[-1]))
    degis(icerde={"lsblk": lsblk(**{"/var": 30}), "sshd": "passwordauthentication yes\n", "systemctl": "x.service loaded failed\n"})
    check("sorunlar görünür", [["bolumler", "sorun", "/var"], ["ssh_parola", "sorun", ""], ["servisler", "sorun", "x.service"]], [[x[2], x[3], x[6]] for x in vm()[3:]])
    degis(icerde={})
    check("okunamayan sorun sayılmaz", ["okunamadi"] * 3, [x[3] for x in vm()[3:]])

    kurulu(vmx={"kurulu": False, "status": "running"})
    rc, out, err = run("bitir")
    check("kurulum sürerken dokunulmaz", (1, True, False, True), (rc, "sürüyor" in err, "qm set" in calls(), (b / "iso/keylab-ayar-105.iso").exists()))
    check("sürerken aşama", "kuruluyor", vm()[0][5])
    kurulu(vmx={"kurulu": False})
    rc, out, err = run("bitir")
    check("yanıt yoksa ISO'lar yerinde kalır", (1, True, False, True), (rc, "yanıt vermedi" in err, "qm set" in calls(), (b / "iso/keylab-ayar-105.iso").exists()))
    kurulu({"lsblk": 'SIZE="99" MOUNTPOINT="/target/var/log/audit"\n'})
    check("canlı kurulum ortamı kurulmuş sayılmaz", (1, False), (run("bitir")[0], "qm set" in calls()))
    kurulu()
    for no, kotu in (("101", "KeyLab'ın açtığı"), ("1; id", "geçersiz"), ("", "geçersiz")):
        rc, out, err = run("bitir", no=no)
        check(f"başka VM'e dokunulmaz: {no!r}", (1, True, []), (rc, kotu in err, [c for c in calls().splitlines() if re.match("qm (set|start)", c)]))
    kurulu(vmx={"ide3": "local:iso/baska.iso,media=cdrom"})
    check("başka ISO çıkarılmaz, silinmez", (0, False, True), (run("bitir")[0], "qm set" in calls(), (b / "iso/keylab-ayar-105.iso").exists()))
    os.rename(b / "etc/pve", b / "etc/yok")
    setup_disi = run("oku")
    os.rename(b / "etc/yok", b / "etc/pve")
    check("Proxmox değilse durur", (1, True), (setup_disi[0], "Proxmox değil" in setup_disi[2]))

    gorev = next(t for t in lib.load("roles/hardening_vm/tasks/main.yml") if "ansible.builtin.command" in t)
    check("istek sunucunun günlüğüne de yazılmaz (no_log)", True, gorev.get("no_log"))

    print("-- playbook (gerçek Ansible, sahte terminal)")
    (b / "env.yml").write_text("all: {children: {hardening: {hosts: {pve: {ansible_connection: local, ansible_become: false, ansible_python_interpreter: '%s'}}}}}\n" % sys.executable)

    def oyna(ad, girdi, **vs):
        """girdi: parola istemine yazılacak satırlar; dönüş (çıkış kodu, ekran)."""
        (b / "vars.json").write_text(json.dumps({"hardening_scan_dir": str(b / "tarama"), **vs}))
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(ROOT)
            os.environ.update({**env, "PATH": f"{b / 'bin'}:{os.environ['PATH']}", "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(b / "at"), "ANSIBLE_REMOTE_TEMP": str(b / "rt"), "ANSIBLE_NOCOLOR": "1"})
            os.execvp("ansible-playbook", ["ansible-playbook", "-vvv", "-i", str(b / "env.yml"), "-e", "@" + str(b / "vars.json"), "playbooks/" + ad])
        ekran, girdi, son = "", list(girdi), time.monotonic() + 120
        while time.monotonic() < son:
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    break
                if not d:
                    break
                ekran += d.decode("utf-8", "replace")
                if girdi and ekran.count("görünmez): ") > (2 - len(girdi)):
                    os.write(fd, (girdi.pop(0) + "\n").encode())
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), ekran

    setup()
    rc, ekran = oyna("vm-olustur.yml", [PAROLA, PAROLA], hardening_vm_spec=SPEC, hardening_vm_key=PUB)
    check("oluşturma: sonuç satırı", (0, True), (rc, "SSHPOCKET_RESULT linux-hardening.vm_create vm=2 keylab=1 tamamlanacak=0" in ekran) if rc == 0 else (rc, ekran[-1500:]))
    check("parola olduğu gibi ulaşır, -vvv çıktısında görünmez", (PAROLA + "\n", False, False), ((b / "openssl").read_text(), "Gizli'" in ekran, OZET in ekran))
    f = b / "tarama/pve/sanal-makineler.tsv"
    check("liste bu bilgisayarda 0600", (0o600, "tur\tad\tdeger\tek\tdurum\tasama\tmetin"), (f.stat().st_mode & 0o777, f.read_text().split("\n")[0]))
    setup(iso=[])
    rc, ekran = oyna("vm-olustur.yml", [], hardening_vm_spec=SPEC, hardening_vm_key=PUB)
    check("denetim geçmezse parola sorulmaz ve neden görünür", (True, False, True), (rc not in (0, None), "görünmez): " in ekran, "Hiçbir şey yapılmadı: Ubuntu Server ISO'su bulunamadı" in ekran))
    kurulu()
    rc, ekran = oyna("vm-tamamla.yml", [], hardening_vm_id="105")
    check("tamamlama: sonuç satırı", (0, True), (rc, "SSHPOCKET_RESULT linux-hardening.vm_finish vm=2 keylab=1 tamamlanacak=0" in ekran))

print("TAMAM" if not lib.fails else f"BASARISIZ: {lib.fails}")
sys.exit(1 if lib.fails else 0)
