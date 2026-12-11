# Anomaly
Anomaly is a leak prevention utility based on the idea of ​​tying data to a single system. A file encrypted with Anomaly cannot be decrypted on another device, as the parent system's UUID is used as the encryption key. Therefore, having gained access to the file system, an attacker will be unable to extract anything from the stolen data without the parent system's UUID, which is only accessible with root privileges. This eliminates one of the attack surfaces for file privacy.

# Requirements
- Pycryptodome
- machineid

# Installation/Execution
```bash
git clone https://github.com/pac1fist24/Anomaly
cd Anomaly
python3 anomaly.py
```

# Usage
```bash
anomaly crypt/decrypt -if input_file_name -of output_file_name
```

# How it works
To encrypt, the program requests the SMBIOSUUID from the system, generates an IV, and encrypts the data using AES-256-CBC. The file is renamed to input_file_name.ext**.anm** to distinguish it from other files.
**WARNING**: The file is REPLACED, not CREATED, so if you are unsure you can decrypt it, create a copy.
