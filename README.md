# CYBERDUDEBIVASH ModeloRAT Hunter v1.1

© 2026 CYBERDUDEBIVASH Ecosystem – All Rights Reserved  
Authorized Production Tool for ModeloRAT Detection & Triage

**Purpose:** Detects ModeloRAT IOCs (process injection, persistence, credential theft, YARA signatures).

## Features
- Process injection & hollowing checks  
- YARA signature scanning (ModeloRAT.yar)  
- Credential theft artifact detection  
- Persistence enumeration (tasks, registry)  
- Remote endpoint scanning (premium)  
- Scheduled tasks (premium)  
- Trending ML anomaly stub (premium)  
- Secure logging & HTML reports  

## Prerequisites
- PowerShell 7+  
- YARA installed (choco install yara) – adjust path in script  
- Premium: scikit-learn for ML (pip install scikit-learn)  

## Usage
.\ModeloRAT_Hunter.ps1 -FullScan -PremiumKey "your-key" -Verbose

## Licensing
- Free: Basic local checks  
- Premium: $99+ for YARA/ML/remote/scheduling/support  
Contact iambivash@cyberdudebivash.com

Push to GitHub & promote!