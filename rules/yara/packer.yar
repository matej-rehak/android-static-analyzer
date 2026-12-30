rule KNOWN_PACKER
{
    meta:
        name = "Komerční packer"
        category = "evasion"
        severity = "medium"
        mitre = "T1406"
        description = "APK obsahuje nativní knihovnu známého packeru (Qihoo 360 Jiagu, Tencent Legu, Bangcle, Baidu, iJiami, NetEase YiDun, APKProtect). Packer zašifruje skutečný kód aplikace a dešifruje ho až za běhu, takže ho statická analýza nevidí. Používají je i legitimní aplikace z čínského trhu, malware ale výrazně častěji."

    condition:
        fileName matches /(^|\/)lib(jiagu|jiagu_art|jiagu_x86|jiagu_a64|shella-[^\/]+|shellx-[^\/]+|shell-super\.[0-9]+|txoprot|secexe|secmain|SecShell|baiduprotect|protectClass|execmain|exec|nesec|NetHTProtect|APKProtect)\.so$/
        or fileName == "assets/ijiami.dat"
}
