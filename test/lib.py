"""Python testleri için ortak yardımcılar (kabuk testlerindeki lib.sh'in karşılığı).

Kullanım (testler `python -I` ile koşar; -I betik klasörünü yola eklemez, bu yüzden önce yol eklenir):

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import lib
    from lib import check  # check(ad, ok, ayrıntı="")        ya da
    from lib import check_eq as check  # check(ad, beklenen, gercek)
    ...
    sys.exit(1 if lib.fails else 0)
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
fails = 0


def check(name, ok, detail=""):
    """ok doğruysa `ok`, değilse `FAIL` basar ve başarısızlık sayacını artırır (ayrıntının son 900 karakteri)."""
    global fails
    if ok:
        print(f"  ok   {name}")
    else:
        fails += 1
        print(f"  FAIL {name} {str(detail)[-900:]}")


def check_eq(name, want, got):
    """beklenen == gerçek ise `ok`, değilse beklenen/gerçek ile `FAIL`."""
    global fails
    if want == got:
        print(f"  ok   {name}")
    else:
        fails += 1
        print(f"  FAIL {name}: beklenen={want!r} gercek={got!r}")


def load(p):
    """Depo köküne göre YAML dosyasını okur."""
    return yaml.safe_load((ROOT / p).read_text(encoding="utf-8"))


def play_tasks(tasks, vars_=None, extra=None, check_mode=False):
    """Verilen görev listesini localhost'ta gerçek Ansible ile koşturur; (çıkış kodu, stdout+stderr) verir.
    vars_: oyun değişkenleri, extra: `-e` JSON, check_mode: `--check`."""
    with tempfile.TemporaryDirectory() as d:
        pb = Path(d) / "p.yml"
        pb.write_text(yaml.safe_dump([{"hosts": "localhost", "connection": "local", "gather_facts": False, "vars": vars_ or {}, "tasks": tasks}], allow_unicode=True), encoding="utf-8")
        cmd = ["ansible-playbook", "-i", str(ROOT / "test/inventory-local.yml"), str(pb)]
        if extra:
            cmd += ["-e", json.dumps(extra)]
        if check_mode:
            cmd.append("--check")
        r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "test/ansible-test.cfg")})
        return r.returncode, r.stdout + r.stderr


def when_text(t):
    """Görevin `when` koşulunu tek dizge olarak verir (liste ise boşlukla birleştirir)."""
    x = t.get("when")
    return " ".join(x) if isinstance(x, list) else str(x)


def eq(name, want, got):
    """check(ad, want == got) + başarısızlıkta beklenen/gerçek ayrıntısı."""
    check(name, want == got, f"beklenen={want!r} gercek={got!r}")
