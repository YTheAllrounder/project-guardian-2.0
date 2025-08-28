#!/usr/bin/env python3
"""
detector_full_candidate_name.py

Usage:
  python3 detector_full_candidate_name.py iscp_pii_dataset.csv

This script reads the CSV with columns: record_id, Data_json
For each row it parses Data_json (JSON string), detects PII per the provided rules,
redacts/masks detected PII, and writes a CSV with columns:
record_id, redacted_data_json, is_pii
"""

import sys, csv, json, re

PHONE_RE = re.compile(r'\b(?:\+91|91)?\D*([6-9]\d{9})\b')  # Indian 10-digit starting 6-9 (loose)
AADHAR_RE = re.compile(r'\b(\d{4})\D*(\d{4})\D*(\d{4})\b')
PASSPORT_RE = re.compile(r'\b([A-Z]\d{7})\b', re.I)  # rough
UPI_RE = re.compile(r'\b([a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,})\b')  # username@bank/handle
EMAIL_RE = re.compile(r'\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b')
IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
# Simple name heuristic: two words with first letters capitalized or tokens longer than 1 char
def looks_like_full_name(s):
    if not s or not isinstance(s,str):
        return False
    parts = [p for p in re.split(r'\s+', s.strip()) if p]
    if len(parts) < 2:
        return False
    # require each part to have alphabet characters
    alpha_parts = [p for p in parts if re.search('[A-Za-z]',p)]
    return len(alpha_parts) >= 2

def mask_phone(p):
    m = re.search(r'(\d)', p)
    digits = re.sub(r'\D','', str(p))
    if len(digits)==10:
        return digits[:2] + 'XXXXXX' + digits[-2:]
    elif len(digits)>4:
        shown = digits[:2] + 'X'*(len(digits)-4) + digits[-2:]
        return shown
    else:
        return '[REDACTED_PHONE]'

def mask_aadhar(s):
    digits = re.sub(r'\D','', str(s))
    if len(digits)==12:
        return digits[:4] + ' XXXX ' + digits[-4:]
    else:
        return '[REDACTED_AADHAR]'

def mask_passport(s):
    s = str(s)
    m = re.search(r'([A-Za-z])(\d{2,5})(\d{2})', s)
    digits = re.sub(r'\s+','',s)
    if len(digits)>=3:
        return digits[0] + 'XXXX' + digits[-2:]
    return '[REDACTED_PASSPORT]'

def mask_upi(s):
    s = str(s)
    if '@' in s:
        local, domain = s.split('@',1)
        masked_local = (local[:2] + 'X'*(max(0,len(local)-2))) if len(local)>2 else 'XX'
        return masked_local + '@' + domain
    return '[REDACTED_UPI]'

def mask_email(s):
    m = EMAIL_RE.search(str(s))
    if not m:
        return '[REDACTED_EMAIL]'
    local, domain = m.group(1), m.group(2)
    if len(local) <=2:
        masked_local = local[0] + 'X'*(max(0,len(local)-1))
    else:
        masked_local = local[:2] + 'X'*(len(local)-2)
    return masked_local + '@' + domain

def mask_name(s):
    parts = re.split(r'\s+', s.strip())
    masked = []
    for p in parts:
        if len(p)<=1:
            masked.append('X')
        else:
            masked.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked)

def detect_standalone_pii(data):
    """Return list of keys that are standalone PII"""
    found = []
    # phone fields: phone, contact, msisdn etc
    for k in ['phone','contact','msisdn']:
        if k in data and data[k]:
            d = str(data[k])
            digits = re.sub(r'\D','', d)
            if len(digits)==10:
                found.append(('phone',k))
    # aadhar
    for k in ['aadhar','aadhaar']:
        if k in data and data[k]:
            if AADHAR_RE.search(str(data[k])):
                found.append(('aadhar',k))
    # passport
    if 'passport' in data and data['passport']:
        if PASSPORT_RE.search(str(data['passport'])):
            found.append(('passport','passport'))
    # upi id
    if 'upi_id' in data and data['upi_id']:
        if UPI_RE.search(str(data['upi_id'])):
            found.append(('upi', 'upi_id'))
    return found

def detect_combinatorial_elements(data):
    """Return list of combinatorial elements present among: name, email, physical address, device/ip"""
    elems = []
    # name: either 'name' field with two tokens OR both first_name and last_name present
    if 'name' in data and data['name'] and looks_like_full_name(data['name']):
        elems.append(('name','name'))
    elif 'first_name' in data and data.get('first_name') and data.get('last_name'):
        # Both present -> full name
        elems.append(('name','first_last'))
    # email
    if 'email' in data and data['email'] and EMAIL_RE.search(str(data['email'])):
        elems.append(('email','email'))
    # physical address: address + city + pin_code or address contains digits + letters
    if 'address' in data and data['address']:
        # require also city and pin_code ideally OR presence of pin
        addr = str(data['address'])
        pin = str(data.get('pin_code') or data.get('pincode') or '')
        if re.search(r'\b\d{6}\b', addr) or re.search(r'\b\d{6}\b', pin) or (data.get('city') and data.get('pin_code')):
            elems.append(('address','address'))
    # device id / ip address (only as combinatorial)
    if ('device_id' in data and data.get('device_id')) or ('ip_address' in data and data.get('ip_address') and IPV4_RE.search(str(data['ip_address']))):
        elems.append(('device','device_or_ip'))
    return elems

def redact_record(data):
    redacted = dict(data)  # shallow copy
    # Redact standalone fields
    # phone/contact
    for k in ['phone','contact','msisdn']:
        if k in redacted and redacted[k]:
            digits = re.sub(r'\D','', str(redacted[k]))
            if len(digits)==10:
                redacted[k] = mask_phone(redacted[k])
    # aadhar
    for k in ['aadhar','aadhaar']:
        if k in redacted and redacted[k]:
            if AADHAR_RE.search(str(redacted[k])):
                redacted[k] = mask_aadhar(redacted[k])
    # passport
    if 'passport' in redacted and redacted['passport']:
        if PASSPORT_RE.search(str(redacted['passport'])):
            redacted['passport'] = mask_passport(redacted['passport'])
    # upi
    if 'upi_id' in redacted and redacted['upi_id']:
        if UPI_RE.search(str(redacted['upi_id'])):
            redacted['upi_id'] = mask_upi(redacted['upi_id'])
    # Emails
    if 'email' in redacted and redacted['email']:
        if EMAIL_RE.search(str(redacted['email'])):
            redacted['email'] = mask_email(redacted['email'])
    # Names
    if 'name' in redacted and redacted['name'] and looks_like_full_name(redacted['name']):
        redacted['name'] = mask_name(redacted['name'])
    elif 'first_name' in redacted and redacted.get('first_name') and redacted.get('last_name'):
        redacted['first_name'] = mask_name(redacted['first_name'])
        redacted['last_name'] = mask_name(redacted['last_name'])
    # Address full redaction if identified
    if 'address' in redacted and redacted['address']:
        addr = str(redacted['address'])
        pin = str(redacted.get('pin_code') or redacted.get('pincode') or '')
        if re.search(r'\b\d{6}\b', addr) or re.search(r'\b\d{6}\b', pin) or (redacted.get('city') and redacted.get('pin_code')):
            redacted['address'] = '[REDACTED_ADDRESS]'
            if 'pin_code' in redacted: redacted['pin_code'] = '[REDACTED_PIN]'
    # device/ip: redact if present and combinatorial detection
    if 'device_id' in redacted and redacted['device_id']:
        redacted['device_id'] = '[REDACTED_DEVICE]'
    if 'ip_address' in redacted and redacted['ip_address']:
        if IPV4_RE.search(str(redacted['ip_address'])):
            redacted['ip_address'] = '[REDACTED_IP]'
    return redacted

def process(infile, outfile):
    with open(infile,newline='',encoding='utf-8') as inf, open(outfile,'w',newline='',encoding='utf-8') as outf:
        reader = csv.DictReader(inf)
        fieldnames = ['record_id','redacted_data_json','is_pii']
        writer = csv.DictWriter(outf, fieldnames=fieldnames)
        writer.writeheader()
        for i,row in enumerate(reader, start=1):
            rec_id = row.get('record_id') or row.get('id') or str(i)
            raw = row.get('Data_json') or row.get('data') or '{}'
            try:
                data = json.loads(raw)
            except Exception:
                # attempt to fix common single-quote style
                try:
                    data = json.loads(raw.replace("'",'"'))
                except Exception:
                    data = {}
            # Detect standalone
            standalone = detect_standalone_pii(data)
            combinatorial = detect_combinatorial_elements(data)
            is_pii = False
            if standalone:
                is_pii = True
            else:
                if len(combinatorial) >= 2:
                    is_pii = True
            # Redact if required
            redacted = redact_record(data) if is_pii else data
            writer.writerow({
                'record_id': rec_id,
                'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
                'is_pii': str(bool(is_pii))
            })

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv")
        sys.exit(1)
    process(sys.argv[1], "redacted_output_candidate_full_name.csv")
