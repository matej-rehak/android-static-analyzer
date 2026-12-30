import "math"

rule HIDDEN_DEX_PAYLOAD
{
    meta:
        name = "Skrytý DEX mimo hlavní kód"
        category = "dropper"
        severity = "high"
        mitre = "T1407"
        description = "APK obsahuje spustitelný kód DEX v jiném souboru než classes.dex, typicky v assets. Dropper ho za běhu načte, aby škodlivou část statická analýza hlavního kódu neviděla."

    condition:
        uint32(0) == 0x0a786564 and not (fileName matches /^classes[0-9]*\.dex$/)
}

rule EMBEDDED_APK
{
    meta:
        name = "Vnořené APK"
        category = "dropper"
        severity = "high"
        mitre = "T1407"
        description = "APK v sobě nese další APK. Dropper ho po spuštění vybalí a nainstaluje jako samostatnou aplikaci se škodlivým kódem."

    strings:
        $manifest = "AndroidManifest.xml"

    condition:
        uint32(0) == 0x04034b50 and $manifest
}

rule ENCRYPTED_PAYLOAD
{
    meta:
        name = "Zašifrovaný soubor v assets"
        category = "evasion"
        severity = "medium"
        mitre = "T1406"
        description = "V assets nebo res/raw je větší soubor s entropií blízkou náhodným datům, který nezačíná hlavičkou žádného běžného komprimovaného formátu. Typicky jde o zašifrovaný DEX nebo knihovnu, kterou aplikace dešifruje až za běhu."

    condition:
        filesize > 32KB
        and (fileName matches /^assets\// or fileName matches /^res\/raw\//)
        // PNG, JPEG, GIF, WebP a WAV (RIFF), OGG, MP3, MP4 (ftyp), ZIP, GZIP, 7z, XZ, WOFF2, Unity
        and uint32(0) != 0x474e5089
        and uint16(0) != 0xd8ff
        and uint32(0) != 0x38464947
        and uint32(0) != 0x46464952
        and uint32(0) != 0x5367674f
        and uint16(0) != 0xfbff
        and uint32(0) & 0x00ffffff != 0x00334449
        and uint32(4) != 0x70797466
        and uint32(0) != 0x04034b50
        and uint16(0) != 0x8b1f
        and uint32(0) != 0xafbc7a37
        and uint32(0) != 0x587a37fd
        and uint32(0) != 0x32464f77
        and uint32(0) != 0x74696e55
        and math.entropy(0, filesize) >= 7.9
}
