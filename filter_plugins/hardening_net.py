# Ağ yardımcıları. Çağıran görev hata olursa bilgi satırını atlar (yalnız gösterim).
from __future__ import annotations

import ipaddress
import re
import shlex

LOOPBACK = ["127.0.0.1/8", "::1"]


def hardening_ip_in_list(address, entries):
    """address, boşlukla ayrılmış entries içindeki bir adres ya da CIDR'ye uyuyorsa True. Çözülemeyen girdi (ad, aralık, dosya) yok sayılır."""
    try:
        ip = ipaddress.ip_address(str(address).strip().split("%")[0])
    except ValueError:
        return False
    for entry in str(entries or "").split():
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def hardening_ignoreip_effective(extra):
    """fail2ban ignoreip: yerel adresler HER ZAMAN başta, ardından kullanıcının adresleri (boşluk ya da virgülle ayrılmış, tekrarsız)."""
    out = list(LOOPBACK)
    for token in re.split(r"[\s,]+", str(extra or "")):
        if token and token not in out:
            out.append(token)
    return " ".join(out)


def hardening_known_hosts_args(ssh_args):
    """ANSIBLE_SSH_EXTRA_ARGS değerindeki UserKnownHostsFile seçenekleri, tek başına çalıştırılan ssh için bağımsız değişken listesi olarak.
    KeyLab taşınabilir (USB) kipte known_hosts dosyasını böyle bildirir; bilinmezse yeni bağlantı denemesi 'Host key verification failed' ile düşer."""
    try:
        words = shlex.split(str(ssh_args or ""))
    except ValueError:
        return []
    out = []
    for i, w in enumerate(words):
        value = words[i + 1] if w == "-o" and i + 1 < len(words) else w[2:] if w.startswith("-o") else ""
        name, eq, path = value.partition("=")
        if len(path) > 2 and path[0] == path[-1] == '"':  # KeyLab boşluklu yolu tırnaklı gönderir; eski sürümü tırnaksız
            path = path[1:-1]
        if eq and name.strip().lower() == "userknownhostsfile" and path and '"' not in path:
            out += ["-o", 'UserKnownHostsFile="%s"' % path if " " in path else "UserKnownHostsFile=" + path]
    return out


class FilterModule:
    def filters(self):
        return {"hardening_ip_in_list": hardening_ip_in_list, "hardening_ignoreip_effective": hardening_ignoreip_effective,
                "hardening_known_hosts_args": hardening_known_hosts_args}
