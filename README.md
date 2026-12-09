
#  Active Directory Security — Nexus360

## Présentation du projet

Projet académique réalisé en troisième année de cybersécurité à Paris Ynov Campus, portant sur l'audit, l'administration et la sécurisation d'une infrastructure Active Directory.

L'objectif était de partir d'un environnement volontairement vulnérable, d'identifier les anomalies de sécurité, de mettre en place des mesures de remédiation et d'évaluer leur efficacité à travers différents audits et tests.

## Architecture du laboratoire

L'environnement repose sur trois machines virtuelles sous VMware Workstation.

| Machine | Système | Rôle |
|---|---|---|
| DC01 | Windows Server 2025 | Contrôleur de domaine, AD DS et DNS |
| FS01 | Windows Server 2025 | Serveur de fichiers et administration |
| PC01 | Windows 11 | Poste utilisateur et tests de sécurité |

- Domaine : `nexus360.lab`
- Réseau virtualisé : NAT
- Gestion centralisée des identités et des ressources

## Travaux réalisés

### 1. Audit et analyse des risques
- Identification des anomalies Active Directory
- Analyse des comptes et des privilèges excessifs
- Audits de sécurité avec PingCastle et PowerShell
- Comparaison des résultats avant et après remédiation

### 2. Gestion des identités et des habilitations
- Organisation des unités d'organisation (OU)
- Mise en place du modèle AGDLP
- Application du principe du moindre privilège
- Séparation des comptes métiers et administratifs
- Mise en place du modèle Tiering (Tier 0, Tier 1 et Tier 2)
- Délégation de contrôle et validation des autorisations

### 3. Sécurisation des ressources
- Configuration des permissions SMB et NTFS
- Suppression des autorisations excessives
- Gestion de l'héritage des permissions
- Tests d'accès autorisés et refusés

### 4. Durcissement par stratégies de groupe (GPO)
- Politique de mots de passe et de verrouillage des comptes
- Restrictions de connexion des comptes administratifs
- Contrôle des applications avec AppLocker
- Verrouillage automatique des sessions
- Analyse des journaux d'événements Windows

### 5. Déploiement de Windows LAPS
- Extension du schéma Active Directory
- Configuration des stratégies LAPS
- Gestion des autorisations de lecture
- Chiffrement et rotation des mots de passe administrateurs locaux
- Tests de validation des accès

### 6. Automatisation et documentation
- Exécution de scripts d'audit PowerShell
- Export et comparaison des résultats au format CSV
- Élaboration d'un tableau de remédiation
- Rédaction d'un règlement de sécurité et d'habilitations

## Technologies et outils

| Technologie | Utilisation |
|---|---|
| Active Directory | Gestion des identités et des accès |
| Windows Server 2025 | Administration de l'infrastructure |
| VMware Workstation | Virtualisation |
| PowerShell | Audit et automatisation |
| PingCastle | Évaluation de la sécurité Active Directory |
| GPO | Application des politiques de sécurité |
| Windows LAPS | Gestion des mots de passe administrateurs locaux |
| AppLocker | Contrôle des applications |
| SMB / NTFS | Gestion des accès aux ressources |
| Kerberos | Authentification |

## Résultats obtenus

### Comparaison des audits PingCastle

| Catégorie | Avant durcissement | Audit final |
|---|---:|---:|
| Objets obsolètes | 55 | 45 |
| Comptes privilégiés | 50 | 50 |
| Anomalies | 45 | 30 |
| Relations d'approbation | 0 | 0 |
| **Score global** | **55/100** | **50/100** |

Les audits PowerShell ont également permis de constater une diminution du nombre d'anomalies recensées, passant de 21 à 18.

Les résultats montrent une amélioration de la sécurité de l'infrastructure, tout en mettant en évidence des axes de progression concernant les comptes privilégiés, les protocoles d'authentification et les politiques d'audit.

## Documentation

Le projet comprend un rapport technique de 51 pages ainsi que des annexes documentant les configurations, les audits et les tests réalisés.

- Rapport technique détaillé
- Rapports d'audit PingCastle
- Exports des stratégies de groupe
- Scripts et résultats d'audit PowerShell
- Démonstrations vidéo des tests de sécurité

## Compétences développées

- Administration et sécurisation Active Directory
- Gestion des identités et des accès (IAM)
- Analyse des risques et remédiation
- Durcissement des systèmes Windows
- Audit de sécurité
- Automatisation avec PowerShell
- Analyse des journaux d'événements
- Documentation technique
- Travail en équipe

## Auteurs

- **Kenza Sirag Omar**
- **Ronan Crenn**

Projet réalisé dans le cadre de la troisième année de cybersécurité à Paris Ynov Campus — 2026.

## Avertissement

Ce projet a été réalisé dans un environnement de laboratoire isolé, à des fins pédagogiques. Les configurations et les tests présentés concernent exclusivement cette infrastructure de formation.
