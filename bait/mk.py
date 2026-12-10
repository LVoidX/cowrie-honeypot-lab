import json,os
os.makedirs('fs/root/.aws',exist_ok=True); os.makedirs('fs/etc/wireguard',exist_ok=True)
a=json.load(open('aws.json'))
open('fs/root/.aws/credentials','w',newline='\n').write(f"[default]\naws_access_key_id = {a['aws_access_key_id']}\naws_secret_access_key = {a['aws_secret_access_key']}\n\n[backup-s3]\naws_access_key_id = {a['aws_access_key_id']}\naws_secret_access_key = {a['aws_secret_access_key']}\n")
open('fs/root/.aws/config','w',newline='\n').write(f"[default]\nregion = {a.get('region') or 'eu-west-1'}\noutput = json\n\n[profile backup-s3]\nregion = eu-west-1\n")
open('fs/etc/wireguard/wg0.conf','w',newline='\n').write("# office VPN - do not share\n"+json.load(open('wireguard.json'))['wg_conf'].replace('\r',''))
canary=json.load(open('my_sql.json'))['usage']
open('fs/root/backup-db.sql','w',newline='\n').write("""-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: 10.40.7.11    Database: studentportal
-- ------------------------------------------------------
-- Server version	8.0.36

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
"""+canary+"""

DROP TABLE IF EXISTS `accounts`;
CREATE TABLE `accounts` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `pw_hash` char(60) NOT NULL,
  `role` varchar(16) NOT NULL DEFAULT 'student',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `accounts` WRITE;
INSERT INTO `accounts` VALUES (1,'admin','$2y$10$Q8m1eN0vYk3rTqv7cZr7reXo0b2Yg1pD4xHn6sLkW9uJvA3fT5c2e','admin'),(2,'backup_svc','$2y$10$Zp4hL9wQe2rTy6uI8oP0aeKj3hG5fD7sA1zX9cV2bN4mQ6wE8rT0y','service');
UNLOCK TABLES;
-- Dump completed on 2026-11-30  3:12:44
""")
open('fs/root/notes.txt','w',newline='\n').write("""TODO (backup box)
- nightly db dump -> /root/backup-db.sql, then sync to s3 with the backup-s3 profile (keys in ~/.aws)
- office vpn config in /etc/wireguard/wg0.conf, only for restores!!
- rotate the aws keys before january
- remove this file
""")
for r,_,fs in os.walk('fs'):
    for f in fs:
        p=os.path.join(r,f); print(p.replace(os.sep,'/'), os.path.getsize(p))
