rule ModeloRAT_Core_IOCs {
    meta:
        description = "Detects ModeloRAT core strings from CYBERDUDEBIVASH IOCs"
        author = "Bivash Kumar – CYBERDUDEBIVASH"
        date = "2026-01-20"
        hash = "example_hash_from_blog"
        copyright = "© 2026 CYBERDUDEBIVASH – All Rights Reserved"

    strings:
        $s1 = "modelo" nocase ascii wide
        $s2 = "ratcore" nocase ascii wide
        $s3 = "tokencollector" nocase ascii wide
        $s4 = "sshagent" nocase ascii wide
        $s5 = "credgrabber" nocase ascii wide

    condition:
        3 of ($s*) 
}

rule ModeloRAT_Persistence {
    meta:
        description = "Detects ModeloRAT persistence patterns"
        author = "Bivash Kumar – CYBERDUDEBIVASH"
        date = "2026-01-20"
        copyright = "© 2026 CYBERDUDEBIVASH – All Rights Reserved"

    strings:
        $p1 = "AppInit_DLLs" nocase ascii
        $p2 = "WMI Subscription" nocase ascii

    condition:
        any of them and filesize < 500KB
}