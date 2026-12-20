"""Python testleri için ortak yardımcılar (kabuk testlerindeki lib.sh'in karşılığı).

Kullanım (testler `python -I` ile koşar; -I betik klasörünü yola eklemez, bu yüzden önce yol eklenir):

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import lib
    from lib import check  # check(ad, ok, ayrıntı="")        ya da
    from lib import check_eq as check  # check(ad, beklenen, gercek)
    ...
    sys.exit(1 if lib.fails else 0)
"""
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
