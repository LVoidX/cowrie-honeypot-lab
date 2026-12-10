import json,os
os.makedirs('fs/root/.aws',exist_ok=True); os.makedirs('fs/etc/wireguard',exist_ok=True)
a=json.load(open('aws.json'))
open('fs/root/.aws/credentials','w',newline='\n').write(f"[backup-s3]\naws_access_key_id = {a['aws_access_key_id']}\naws_secret_access_key = {a['aws_secret_access_key']}\n")  # round 9: = aws configure --profile backup-s3
open('fs/root/.aws/config','w',newline='\n').write("[profile backup-s3]\nregion = eu-west-1\noutput = json\n")
open('fs/etc/wireguard/wg0.conf','w',newline='\n').write("# office VPN - do not share\n"+json.load(open('wireguard.json'))['wg_conf'].replace('\r',''))
# round 11b (owner's decision): no MySQL-dump canarytoken any more (my_sql.json is unused); an ordinary mysqldump
# of studentportal with fictional rows. patches/persona.py writes the same text (_STUDENTPORTAL_DUMP), mode 0600.
open('fs/root/backup-db.sql','w',newline='\n').write("""-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: 10.40.7.11    Database: studentportal
-- ------------------------------------------------------
-- Server version	8.0.36

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `accounts`
--

DROP TABLE IF EXISTS `accounts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `accounts` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `pw_hash` char(60) NOT NULL,
  `role` varchar(16) NOT NULL DEFAULT 'student',
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `accounts`
--

LOCK TABLES `accounts` WRITE;
/*!40000 ALTER TABLE `accounts` DISABLE KEYS */;
INSERT INTO `accounts` VALUES (1,'admin','$2y$10$Q8m1eN0vYk3rTqv7cZr7reXo0b2Yg1pD4xHn6sLkW9uJvA3fT5c2e','admin'),(2,'backup_svc','$2y$10$Zp4hL9wQe2rTy6uI8oP0aeKj3hG5fD7sA1zX9cV2bN4mQ6wE8rT0y','service');
/*!40000 ALTER TABLE `accounts` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `courses`
--

DROP TABLE IF EXISTS `courses`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `courses` (
  `id` int NOT NULL AUTO_INCREMENT,
  `code` varchar(16) NOT NULL,
  `title` varchar(128) NOT NULL,
  `ects` tinyint unsigned NOT NULL DEFAULT '5',
  PRIMARY KEY (`id`),
  UNIQUE KEY `code` (`code`)
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `courses`
--

LOCK TABLES `courses` WRITE;
/*!40000 ALTER TABLE `courses` DISABLE KEYS */;
INSERT INTO `courses` VALUES (1,'ICT-101','Introduction to Programming',5),(2,'ICT-114','Networks and Routing',5),(3,'ICT-121','Databases',5),(4,'ICT-133','IT Service Management',3),(5,'ICT-140','Linux Administration',5),(6,'ICT-152','Security Basics',3);
/*!40000 ALTER TABLE `courses` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `enrollments`
--

DROP TABLE IF EXISTS `enrollments`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `enrollments` (
  `id` int NOT NULL AUTO_INCREMENT,
  `student_id` int NOT NULL,
  `course_id` int NOT NULL,
  `enrolled_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `grade` decimal(3,1) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `student_course` (`student_id`,`course_id`),
  KEY `course_id` (`course_id`),
  CONSTRAINT `enrollments_ibfk_1` FOREIGN KEY (`student_id`) REFERENCES `students` (`id`) ON DELETE CASCADE,
  CONSTRAINT `enrollments_ibfk_2` FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=41 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `enrollments`
--

LOCK TABLES `enrollments` WRITE;
/*!40000 ALTER TABLE `enrollments` DISABLE KEYS */;
INSERT INTO `enrollments` VALUES (1,1,1,'2024-09-13 09:00:34',7.2),(2,1,2,'2024-09-19 11:29:34',8.0),(3,1,5,'2024-09-12 09:32:09',7.5),(4,1,6,'2024-09-12 14:42:17',8.5),(5,2,2,'2024-09-13 16:42:36',8.0),(6,2,5,'2024-09-19 16:31:14',6.0),(7,3,1,'2024-09-12 10:05:04',5.5),(8,3,2,'2024-09-18 09:29:22',6.5),(9,3,6,'2024-09-15 11:54:11',8.5),(10,4,2,'2024-09-20 16:01:11',4.5),(11,4,6,'2024-09-16 15:32:05',4.5),(12,5,2,'2024-09-13 17:25:43',6.5),(13,5,5,'2024-09-20 16:53:08',6.5),(14,6,5,'2024-09-19 14:50:32',6.0),(15,6,6,'2024-09-13 16:22:21',5.5),(16,7,2,'2024-09-17 09:34:34',6.8),(17,7,3,'2024-09-16 08:12:13',5.5),(18,7,4,'2024-09-14 17:54:33',7.2),(19,7,6,'2024-09-12 10:21:35',4.5),(20,8,2,'2025-09-18 12:05:31',9.0),(21,8,3,'2025-09-11 13:45:57',6.5),(22,8,5,'2025-09-10 11:20:06',NULL),(23,9,1,'2025-09-19 13:11:53',4.5),(24,9,2,'2025-09-18 15:06:58',7.5),(25,9,6,'2025-09-11 10:29:50',NULL),(26,10,1,'2025-09-17 14:36:08',5.5),(27,10,2,'2025-09-15 15:10:56',8.0),(28,10,6,'2025-09-10 09:08:20',NULL),(29,11,1,'2025-09-13 11:11:58',5.0),(30,11,2,'2025-09-16 15:26:16',7.2),(31,11,6,'2025-09-19 13:35:25',NULL),(32,12,1,'2025-09-15 16:12:29',5.5),(33,12,2,'2025-09-18 08:01:27',9.0),(34,12,5,'2025-09-08 17:30:40',NULL),(35,12,6,'2025-09-11 11:08:25',NULL),(36,13,2,'2025-09-08 10:00:30',7.0),(37,13,4,'2025-09-19 17:57:43',NULL),(38,13,6,'2025-09-14 15:20:28',NULL),(39,14,3,'2025-09-10 09:57:21',7.0),(40,14,6,'2025-09-20 15:24:54',NULL);
/*!40000 ALTER TABLE `enrollments` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `students`
--

DROP TABLE IF EXISTS `students`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `students` (
  `id` int NOT NULL AUTO_INCREMENT,
  `student_no` varchar(16) NOT NULL,
  `first_name` varchar(64) NOT NULL,
  `last_name` varchar(64) NOT NULL,
  `email` varchar(128) NOT NULL,
  `pw_hash` char(60) NOT NULL,
  `cohort` smallint NOT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `student_no` (`student_no`),
  UNIQUE KEY `email` (`email`)
) ENGINE=InnoDB AUTO_INCREMENT=15 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `students`
--

LOCK TABLES `students` WRITE;
/*!40000 ALTER TABLE `students` DISABLE KEYS */;
INSERT INTO `students` VALUES (1,'s2400137','Anna','Voorbeeld','a.voorbeeld@student.studentportal.local','$2y$10$Zv3Y/AIVlV6DnzHfa.0M60fPH77etfkzOTR/pk80RP5cp10HZH1VB',2024,'2024-09-04 12:26:41'),(2,'s2400174','Jan','Proefmans','j.proefmans@student.studentportal.local','$2y$10$nbnba1MeIkR096GykuKQgjOXD3PoVksc0Fan7QVmKhWVgIY.aOStv',2024,'2024-09-01 12:34:32'),(3,'s2400211','Sanne','Testbeek','s.testbeek@student.studentportal.local','$2y$10$HAeB/Bmxt7mVkROH2qDrKxGpinffzZRdey8NmH/IvaHGoiJANIR6h',2024,'2024-09-05 14:14:45'),(4,'s2400248','Pieter','Fictief','p.fictief@student.studentportal.local','$2y$10$R1hVtz5zJZi2KcHtTIDZwF.FLYHVMhDbQ75m1.kNzK0F6r.4VNEeG',2024,'2024-09-01 09:24:39'),(5,'s2400285','Lotte','Demo','l.demo@student.studentportal.local','$2y$10$Bw5Qt4JAgygkyNGvM89E8tR7Dsi2tsa.1LG5Y2tsmOC8G9Plv.JaK',2024,'2024-09-01 11:29:47'),(6,'s2400322','Daan','Steekproef','d.steekproef@student.studentportal.local','$2y$10$AkjTi3yzjHgmrswNazB/KhdMpVU4mzHuJJH8W7Nw0/KGU.Vl9fwpl',2024,'2024-09-03 16:27:53'),(7,'s2400359','Fleur','Placeholder','f.placeholder@student.studentportal.local','$2y$10$26NhUk1JlZvZ82hwzJPJxyJlgKf031wRl1.exIgIV6Ch1izZftuEU',2024,'2024-09-05 15:43:14'),(8,'s2400396','Bram','Oefenaar','b.oefenaar@student.studentportal.local','$2y$10$eVq5UrSF7uMXgzhyetjk3ZCPTZwsYcViRK2kf1W/Y/QrFG4/j7nPo',2025,'2025-09-03 09:11:07'),(9,'s2400433','Noor','Testkamp','n.testkamp@student.studentportal.local','$2y$10$GFYin1n98AKzVbtI9zm.KXKjhxPb.bYceNlbPw6UX/NfOYEOVyg4H',2025,'2025-09-05 16:15:03'),(10,'s2400470','Ruben','Dummy','r.dummy@student.studentportal.local','$2y$10$zABENquHdUQD5MT3rNlQvWDgQnvZ1pF7AvT4pO5QrSv0k180mDLMq',2025,'2025-09-05 16:11:58'),(11,'s2400507','Iris','Voorproef','i.voorproef@student.studentportal.local','$2y$10$AOFXjdx29k.kRymQedXF4a.uQI.kxyy81s1GyBkt8tMmZHPJ4pRuu',2025,'2025-09-06 12:52:06'),(12,'s2400544','Thijs','Probeer','t.probeer@student.studentportal.local','$2y$10$iI4NMZg.Qv.QSi6mryg8P9UV4Efx1nasa/HxG5PbIJJB3vGeshuy6',2025,'2025-09-01 09:09:25'),(13,'s2400581','Eva','Nepdorp','e.nepdorp@student.studentportal.local','$2y$10$SlS23BXz.Fa2JdBnIne4mf8PPpU6B2Py77qCZ1tN9fML7O86fIjGD',2025,'2025-09-06 12:32:50'),(14,'s2400618','Lars','Mockveld','l.mockveld@student.studentportal.local','$2y$10$BQhkilUl.LRPu.oAxbf46tFmgXOkuNxmj6KgZBMfPlvb9PNuf7IyY',2025,'2025-09-02 09:37:10');
/*!40000 ALTER TABLE `students` ENABLE KEYS */;
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-10-29 14:06:31
""")
# round 10: the deployed notes.txt / wg0.conf header are rewritten by patches/persona.py (ordinary admin notes)
open('fs/root/notes.txt','w',newline='\n').write("""TODO (backup box)
- nightly db dump -> /root/backup-db.sql, then sync to s3 with the backup-s3 profile (keys in ~/.aws)
- office vpn config in /etc/wireguard/wg0.conf, only for restores!!
- rotate the aws keys before january
- remove this file
""")
for r,_,fs in os.walk('fs'):
    for f in fs:
        p=os.path.join(r,f); print(p.replace(os.sep,'/'), os.path.getsize(p))
