// Detection confusers (regression for QA M5): 209 ordinary inputs that are not any
// structured format - prose in 16 languages, numbers, hashes, UUIDs, random hex / base64,
// paths, code, logs, single characters, 1 MB runs. No binary-format or token viewer may
// claim any of them with a successful parse. Sample list from QA confusers.mjs; random
// values come from a seeded generator so the corpus is stable.
import crypto from 'crypto';

let seed = 0x9e3779b9;
function rnd(n) {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; b[i] = seed & 0xff; }
  return b;
}
function uuid() { const h = rnd(16).toString('hex'); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-a' + h.slice(17, 20) + '-' + h.slice(20, 32); }

export async function run(t) {
  const R = await import('../../src/lib/viewers/registry.js');
  const C = [];
  const add = (name, s) => C.push([name, s]);
  const prose={en:'The quick brown fox jumps over the lazy dog. It was a bright cold day in April.',pl:'Zażółć gęślą jaźń. Litwo, ojczyzno moja, ty jesteś jak zdrowie.',de:'Falsches Üben von Xylophonmusik quält jeden größeren Zwerg.',fr:"Portez ce vieux whisky au juge blond qui fume. L'été est là.",es:'El veloz murciélago hindú comía feliz cardillo y kiwi.',ru:'Съешь же ещё этих мягких французских булок, да выпей чаю.',zh:'敏捷的棕色狐狸跳过了懒狗。我们今天去公园散步。',ja:'いろはにほへと ちりぬるを わかよたれそ つねならむ',ar:'نص حكيم له سر قاطع وذو شأن عظيم مكتوب على ثوب أخضر',he:'דג סקרן שט בים מאוכזב ולפתע מצא חברה',ko:'키스의 고유조건은 입술끼리 만나야 하고 특별한 기술은 필요치 않다',el:'Ξεσκεπάζω την ψυχοφθόρα βδελυγμία',hi:'ऋषियों को सताने वाले दुष्ट राक्षसों के राजा रावण का सर्वनाश करने वाले',tr:'Pijamalı hasta yağız şoföre çabucak güvendi.',cs:'Příliš žluťoučký kůň úpěl ďábelské ódy.',emoji:'Great job 🎉🔥 see you soon 👋'};
  for (const [k,v] of Object.entries(prose)) { add('prose-'+k,v); add('prose-'+k+'-word',v.split(/\s+/)[1]||v.slice(0,3)); }
  for (const n of ['0','1','42','-7','3.14159','1e10','1700000000','1796851099000','0x1F','007','123456789012345678901234567890','1,234.56','NaN','Infinity','12/09/2026','2026-12-09T21:00:00Z','21:00','+48 600 700 800','4111 1111 1111 1111','192.168.1.1','2001:db8::1','10.0.0.0/8','AA:BB:CC:DD:EE:FF','255.255.255.0']) add('num:'+n,n);
  for (const h of ['md5','sha1','sha256','sha512']) { add('hash-'+h, crypto.createHash(h).update('x').digest('hex')); add('hash-'+h+'-upper', crypto.createHash(h).update('y').digest('hex').toUpperCase()); add('hash-'+h+'-b64', crypto.createHash(h).update('z').digest('base64')); }
  add('bcrypt','$2b$12$KIXQJ7Fh3n0v1YkGx5mWUeD0p7r8sX1C4s2a6L0tQ9Wq3y1b5nV4G'); add('ntlmhash','aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c'); add('sha512crypt','$6$rounds=5000$salt$IxDD3jeSOb5eB1CX5LBsqZFVkJdido3OUILO5Ifz5iwMuTS4XMS130MTSuDDl3aCI6WouIL9AjRbLCelDCy.g.');
  for (let i=0;i<4;i++) add('uuid'+i, uuid()); add('uuid-nodash', uuid().replace(/-/g,'')); add('ulid','01ARZ3NDEKTSV4RRFFQ69G5FAV'); add('objectid','65a1b2c3d4e5f60718293a4b');
  for (const n of [4,8,12,16,24,32,48,64,100,256,1024,4096]) { add('b64rand'+n, rnd(n).toString('base64')); add('b64urlrand'+n, rnd(n).toString('base64url')); add('hexrand'+n, rnd(n).toString('hex')); }
  add('hex-spaced', rnd(32).toString('hex').match(/../g).join(' ')); add('hex-colon', rnd(20).toString('hex').match(/../g).join(':'));
  for (const p of ['/etc/passwd','C:\\Windows\\System32\\drivers\\etc\\hosts','~/.ssh/id_rsa','./src/index.js','../../../etc/shadow','\\\\server\\share\\file.txt','/usr/lib/x86_64-linux-gnu/libc.so.6']) add('path:'+p,p);
  add('email-hdr','From: Alice <alice@example.com>\nTo: bob@example.com\nSubject: Re: meeting\nDate: Tue, 8 Dec 2026 10:00:00 +0100\nMessage-ID: <abc@example.com>');
  add('email-addr','alice@example.com');
  add('js','function add(a, b) {\n  return a + b; // sum\n}\nconsole.log(add(1, 2));');
  add('python','import os\n\ndef main():\n    print("hello")\n\nif __name__ == "__main__":\n    main()\n');
  add('c','#include <stdio.h>\nint main(void) { printf("hi\\n"); return 0; }');
  add('go','package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("hi")\n}');
  add('rust','fn main() {\n    let x: Vec<u8> = vec![1, 2, 3];\n    println!("{:?}", x);\n}');
  add('bash','#!/bin/bash\nset -euo pipefail\nfor f in *.txt; do echo "$f"; done');
  add('powershell','Get-ChildItem -Path C:\\ | Where-Object { $_.Length -gt 1MB } | Select-Object Name');
  add('css','body { margin: 0; font-family: sans-serif; }\n.a:hover { color: #fff; }');
  add('html','<!doctype html><html><head><title>x</title></head><body><p>Hello</p></body></html>');
  add('sql','SELECT u.id, u.name FROM users u WHERE u.email = \'a@b.c\' AND u.active = 1 ORDER BY u.id DESC LIMIT 10;');
  add('sql-insert',"INSERT INTO t (a,b) VALUES (1,'x'),(2,'y');");
  add('md','# Title\n\n- item one\n- item two\n\n**bold** and `code`\n\n| a | b |\n|---|---|\n| 1 | 2 |');
  add('log-apache','127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "-" "Mozilla/4.08"');
  add('log-syslog','Dec  9 21:00:01 host sshd[1234]: Accepted publickey for root from 10.0.0.5 port 50000 ssh2: ED25519 SHA256:abc');
  add('log-json-ish','2026-12-09T21:00:00.000Z INFO [main] Server started on port 8080 (pid=123)');
  add('log-win','An account was successfully logged on. Subject: Security ID: S-1-5-18 Account Name: WS01$ Logon Type: 3');
  add('stacktrace','Traceback (most recent call last):\n  File "x.py", line 1, in <module>\n    1/0\nZeroDivisionError: division by zero');
  add('java-trace','Exception in thread "main" java.lang.NullPointerException\n\tat com.example.Foo.bar(Foo.java:10)\n\tat com.example.Main.main(Main.java:5)');
  for (const c of ['a','Z','0','{','[','<','"',"'",'-','=','.',':',';','#','/','\\','%','&','~','€','ż','\t','\n',' ']) add('char:'+JSON.stringify(c),c);
  add('empty',''); add('ws','   \n\t  \r\n '); add('ws-only-newlines','\n\n\n');
  add('1MB-a','a'.repeat(1<<20)); add('1MB-A','A'.repeat(1<<20)); add('1MB-0','0'.repeat(1<<20)); add('1MB-space-x', 'x '.repeat(1<<19));
  add('longline', Array.from({length:20000},(_,i)=>'word'+i).join(' '));
  add('base32','JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'); add('pgp-fingerprint','04B3 02B9 CA29 7720 4C8E  99B0 71F1 0A69 F58F 5C43');
  add('btc','bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'); add('eth','0x52908400098527886E0F7030069857D2E4169EE7'); add('ipv6-full','fe80:0000:0000:0000:0204:61ff:fe9d:f156');
  add('word-true','true'); add('word-null','null'); add('word-yes','yes'); add('key=value','key=value'); add('a:b','a: b'); add('kv-colon','Name: John Smith');
  add('version','v1.2.3-beta+exp.sha.5114f85'); add('semver-list','1.0.0\n1.1.0\n2.0.0'); add('aws-key','AKIAIOSFODNN7EXAMPLE'); add('gh-token','ghp_'+rnd(27).toString('base64url').slice(0,36)); add('slack','xoxb-'+'1234567890-1234567890123-'+rnd(18).toString('base64url'));
  add('dotted3','alpha.beta.gamma'); add('dotted-domain','www.example.co.uk'); add('fqdn-3parts-b64', 'abcDEF12.ghiJKL34.mnoPQR56');
  add('filename','report.final.v2.pdf'); add('mac-ver','10.15.7'); add('ip-port','10.0.0.1:8080');
  add('tsv-like','name\tage'); add('csv-1line','a,b,c'); add('prose-commas','Hello, world, how are you, today?'); add('poem','Roses are red\nViolets are blue\nSugar is sweet\nAnd so are you');
  add('url-simple','https://example.com'); add('regex','^(?:[a-z0-9!#$%&*+/=?^_`{|}~-]+)@example\\.com$');
  add('latex','\\begin{equation} E = mc^2 \\end{equation}'); add('json-in-prose','The config {"a":1} is set.');
  add('b64-of-text', Buffer.from('just some ordinary words here').toString('base64')); add('b64-of-text-pl', Buffer.from('Zażółć gęślą jaźń i inne słowa').toString('base64'));
  add('hex-of-text', Buffer.from('hello world').toString('hex'));
  add('binary-rand-latin1', rnd(64).toString('latin1'));
  const TOK = new Set(['jwt','jwe','jwks','paseto','saml','fernet','macaroon','signed-cookie','aws-sigv4','otpauth','java-serialization','pickle','php-serialize','ruby-marshal','nrbf','viewstate','ntlm','spnego','kerberos','kerberos-ccache','keytab','x509','x509-chain','pkcs7','csr','crl','ocsp-request','ocsp-response','pkcs12','pkcs8','asn1','snmp','ssh-key','ssh-cert','openssh-private-key','known-hosts','authorized-keys','openpgp','age','minisign','signify','cbor','msgpack','bson','bencode','avro','bplist','protobuf','thrift','http-header']);
  t.ok('confusers corpus size', C.length >= 200, String(C.length));
  for (const [name, s] of C) {
    const rows = await R.detectAll(s);
    const claims = rows.filter((r) => TOK.has(r.viewer.id) && r.parsed !== false);
    t.ok('confuser ' + name + ' not claimed', claims.length === 0, claims.map((r) => r.viewer.id + ':' + r.confidence.toFixed(2)).join(' '));
    t.ok('confuser ' + name + ' not auto-opened as binary/token', !rows.some((r) => r.recognised && TOK.has(r.viewer.id)));
  }
}
