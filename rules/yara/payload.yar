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
