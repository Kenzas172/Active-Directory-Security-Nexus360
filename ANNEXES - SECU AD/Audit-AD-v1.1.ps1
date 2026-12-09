<#
.SYNOPSIS
  Audit-AD.ps1 - Audit des comptes et delegations Active Directory (v1.1, version complete ; dates au format jj/mm/aaaa).

.DESCRIPTION
  LECTURE SEULE : aucune commande Set-, Add-, Remove-, Disable- ou Move-.
  Neuf controles, ceux du squelette du J1 :
    1 comptes actifs inactifs ou jamais connectes   6 membres recursifs des groupes privilegies
    2 mot de passe sans expiration                    7 adminCount=1 orphelin
    3 mot de passe facultatif (PasswordNotRequired)   8 delegation non contrainte hors DC
    4 pre-authentification Kerberos desactivee        9 delegations dangereuses sur les OU
    5 utilisateurs avec SPN
  Chaque ligne porte une gravite et un niveau de confiance : un resultat est un POINT A EXAMINER,
  pas une anomalie prouvee (ex. LastLogonDate est approximatif ; un SPN n'est pas une faille en soi).
  Un controle en echec produit une ligne ERREUR : "0 resultat" et "controle impossible" ne se confondent pas.

  Sorties (horodatage unique, UTF-8, separateur ;) :
    audit-ad-<date>.csv          constats
    audit-ad-<date>-synthese.csv nombre de constats par controle, ou ERREUR

.PARAMETER Exceptions
  CSV facultatif (Controle;Objet;Justification) : les constats correspondants restent dans le rapport
  avec la justification, ils ne sont pas supprimes (tracabilite).

.EXAMPLE
  .\Audit-AD.ps1 -Sortie C:\Audit\CSV
  .\Audit-AD.ps1 -Sortie C:\Audit\CSV -Exceptions C:\Audit\exceptions.csv -JoursInactivite 60

.NOTES
  Machine : SRV-FS01 (ou toute machine avec RSAT AD). Compte : compte standard ou adm-t1 suffit
  (lecture LDAP). Cela montre aussi qu'un simple utilisateur du domaine peut lire ces informations.
  Windows PowerShell 5.1. Version 1.0 - 26/11/2026, executee sur le lab de reference le 29/11/2026. Version 1.1 - 02/12/2026 : dates lisibles (jj/mm/aaaa).
#>
[CmdletBinding()]
param(
    [string]$Sortie = 'C:\Audit\CSV',
    [int]$JoursInactivite = 90,
    [string]$Exceptions
)

try { Import-Module ActiveDirectory -ErrorAction Stop }
catch { Write-Error 'Module ActiveDirectory introuvable. Serveur : Install-WindowsFeature RSAT-AD-PowerShell'; exit 1 }

$null = New-Item -Path $Sortie -ItemType Directory -Force
$horo     = Get-Date -Format 'yyyyMMdd-HHmmss'
$dom      = Get-ADDomain
$sidDom   = $dom.DomainSID.Value
$seuil    = (Get-Date).AddDays(-$JoursInactivite)
$rapport  = [System.Collections.Generic.List[object]]::new()
$synthese = [System.Collections.Generic.List[object]]::new()

$listeExceptions = @()
if ($Exceptions -and (Test-Path $Exceptions)) { $listeExceptions = @(Import-Csv $Exceptions -Delimiter ';') }

function Ajouter {
    param($Controle, $Objet, $Detail, [ValidateSet('Haute','Moyenne','Basse','Info')]$Gravite, [ValidateSet('Forte','Moyenne','Faible')]$Confiance)
    $exc = $listeExceptions | Where-Object { $_.Controle -eq $Controle -and $_.Objet -eq $Objet } | Select-Object -First 1
    $rapport.Add([pscustomobject]@{
        Date = (Get-Date -Format s); Controle = $Controle; Objet = $Objet; Detail = $Detail
        Gravite = $Gravite; Confiance = $Confiance; Exception = if ($exc) { $exc.Justification } else { '' }
    })
}

# Execute un controle, compte ses constats, distingue "0 constat" et "echec"
function Controler {
    param([string]$Nom, [scriptblock]$Bloc)
    $avant = $rapport.Count
    try {
        & $Bloc
        $synthese.Add([pscustomobject]@{ Controle = $Nom; Statut = 'OK'; Constats = $rapport.Count - $avant; Message = '' })
    } catch {
        $synthese.Add([pscustomobject]@{ Controle = $Nom; Statut = 'ERREUR'; Constats = $rapport.Count - $avant; Message = $_.Exception.Message })
        Write-Warning "Controle '$Nom' en echec : $($_.Exception.Message)"
    }
}

# Groupes proteges par AdminSDHolder (SID) : sert aux controles 5, 6 et 7
$sidProteges = @(
    "$sidDom-512", "$sidDom-516", "$sidDom-518", "$sidDom-519", "$sidDom-521", "$sidDom-526", "$sidDom-527",
    'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552'
)
$membresProteges = @{}   # SamAccountName -> liste des groupes
foreach ($sid in $sidProteges) {
    try {
        $g = Get-ADGroup -Identity $sid -ErrorAction Stop
        Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | ForEach-Object {
            if (-not $membresProteges.ContainsKey($_.SamAccountName)) { $membresProteges[$_.SamAccountName] = @() }
            $membresProteges[$_.SamAccountName] += $g.Name
        }
    } catch { }   # groupes -518/-519 absents dans un domaine enfant : normal
}

# ---------------- 1. Comptes actifs inactifs ou jamais connectes ----------------
Controler 'Compte inactif' {
    Get-ADUser -Filter 'Enabled -eq $true' -Properties LastLogonDate, whenCreated |
        Where-Object { $_.SamAccountName -ne 'krbtgt' -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $seuil) } |
        ForEach-Object {
            $recent = $_.whenCreated -gt $seuil
            $detail = if ($_.LastLogonDate) { "Derniere connexion approx. : $($_.LastLogonDate)" } else { 'Jamais connecte' }
            $detail += " | cree le $($_.whenCreated.ToString('dd/MM/yyyy HH:mm'))"
            # Compte cree recemment et jamais utilise : cas normal du lab (confiance faible)
            Ajouter 'Compte inactif' $_.SamAccountName $detail 'Moyenne' $(if ($recent) { 'Faible' } else { 'Moyenne' })
        }
}

# ---------------- 2. Mot de passe sans expiration ----------------
Controler 'Mot de passe sans expiration' {
    Get-ADUser -Filter 'Enabled -eq $true -and PasswordNeverExpires -eq $true' -Properties ServicePrincipalName |
        ForEach-Object {
            $info = if ($_.ServicePrincipalName) { 'compte avec SPN (service ?) : preferer gMSA/dMSA' } else { '' }
            Ajouter 'Mot de passe sans expiration' $_.SamAccountName $info 'Moyenne' 'Forte'
        }
}

# ---------------- 3. Mot de passe facultatif ----------------
Controler 'Mot de passe facultatif' {
    Get-ADUser -Filter 'PasswordNotRequired -eq $true' -Properties Enabled |
        ForEach-Object {
            # L'indicateur autorise un mot de passe vide ; il ne prouve pas que le mot de passe EST vide
            Ajouter 'Mot de passe facultatif' $_.SamAccountName "Enabled=$($_.Enabled) | indicateur PASSWD_NOTREQD" $(if ($_.Enabled) { 'Haute' } else { 'Basse' }) 'Forte'
        }
}

# ---------------- 4. Pre-authentification Kerberos desactivee ----------------
Controler 'Pre-auth Kerberos desactivee' {
    Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties Enabled |
        ForEach-Object { Ajouter 'Pre-auth Kerberos desactivee' $_.SamAccountName "Enabled=$($_.Enabled) | expose a l'AS-REP roasting" $(if ($_.Enabled) { 'Haute' } else { 'Basse' }) 'Forte' }
}

# ---------------- 5. Utilisateurs avec SPN ----------------
Controler 'Utilisateur avec SPN' {
    Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, 'msDS-SupportedEncryptionTypes', PasswordLastSet, Enabled |
        Where-Object { $_.SamAccountName -ne 'krbtgt' } |
        ForEach-Object {
            $priv = $membresProteges.ContainsKey($_.SamAccountName)
            $enc  = $_.'msDS-SupportedEncryptionTypes'
            $detail = "SPN : $($_.ServicePrincipalName -join ', ') | msDS-SupportedEncryptionTypes=$enc | mot de passe defini le $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('dd/MM/yyyy HH:mm') } else { 'jamais' })"
            if ($priv) { $detail += " | PRIVILEGIE via $($membresProteges[$_.SamAccountName] -join ', ')" }
            Ajouter 'Utilisateur avec SPN' $_.SamAccountName $detail $(if ($priv) { 'Haute' } else { 'Moyenne' }) 'Moyenne'
        }
}

# ---------------- 6. Membres recursifs des groupes privilegies ----------------
Controler 'Membre de groupe privilegie' {
    foreach ($nom in $membresProteges.Keys) {
        # Les comptes ordinateurs des DC (groupe -516) sont attendus : on ne les signale pas
        $groupes = $membresProteges[$nom] | Where-Object { $_ -ne (Get-ADGroup "$sidDom-516").Name }
        if ($groupes) { Ajouter 'Membre de groupe privilegie' $nom "Via : $(($groupes | Sort-Object -Unique) -join ', ')" 'Info' 'Forte' }
    }
}

# ---------------- 7. adminCount=1 orphelin ----------------
Controler 'adminCount orphelin' {
    Get-ADUser -LDAPFilter '(adminCount=1)' -Properties adminCount, nTSecurityDescriptor |
        Where-Object { $_.SamAccountName -notin 'krbtgt' -and $_.SID.Value -ne "$sidDom-500" -and -not $membresProteges.ContainsKey($_.SamAccountName) } |
        ForEach-Object {
            $protege = $_.nTSecurityDescriptor.AreAccessRulesProtected
            Ajouter 'adminCount orphelin' $_.SamAccountName "adminCount=1 sans groupe protege | heritage ACL coupe=$protege" 'Moyenne' 'Forte'
        }
}

# ---------------- 8. Delegation non contrainte hors DC ----------------
Controler 'Delegation non contrainte' {
    # userAccountControl TRUSTED_FOR_DELEGATION (0x80000) ; DC exclus par primaryGroupID 516/521
    Get-ADObject -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -Properties primaryGroupID, sAMAccountName, objectClass |
        Where-Object { $_.primaryGroupID -notin 516, 521 } |
        ForEach-Object { Ajouter 'Delegation non contrainte' $_.sAMAccountName "Classe : $($_.objectClass)" 'Haute' 'Forte' }
}

# ---------------- 9. Delegations dangereuses sur les OU ----------------
Controler 'Delegation dangereuse sur OU' {
    # ACE explicites seulement (les ACE heritees sont vues sur l'objet ou elles sont posees)
    # Principaux attendus par defaut, exclus : SYSTEM, Administrateurs, Admins du domaine, Admins de l'entreprise,
    # CREATEUR PROPRIETAIRE, Operateurs de compte et d'impression (droits par defaut, signales au controle 6),
    # Controleurs de domaine de l'entreprise, SELF.
    $attendus = @('S-1-5-18', 'S-1-5-32-544', "$sidDom-512", "$sidDom-519", 'S-1-3-0', 'S-1-5-32-548', 'S-1-5-32-550', 'S-1-5-9', 'S-1-5-10')
    $dangereux = 'CreateChild|GenericAll|GenericWrite|WriteDacl|WriteOwner'
    $cibles = @(Get-ADOrganizationalUnit -Filter * | Select-Object -ExpandProperty DistinguishedName) + @($dom.DistinguishedName)
    foreach ($cible in $cibles) {
        $acl = Get-Acl -Path "AD:\$cible"
        foreach ($ace in $acl.Access) {
            if ($ace.IsInherited -or $ace.AccessControlType -ne 'Allow') { continue }
            if ($ace.ActiveDirectoryRights.ToString() -notmatch $dangereux) { continue }
            $sid = try { $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $ace.IdentityReference.Value }
            if ($sid -in $attendus) { continue }
            $type = if ($ace.ObjectType -ne [Guid]::Empty) { " | limite au type $($ace.ObjectType)" } else { ' | tous types d''objets' }
            Ajouter 'Delegation dangereuse sur OU' $cible "$($ace.IdentityReference) : $($ace.ActiveDirectoryRights)$type" 'Haute' 'Moyenne'
        }
    }
}

# ---------------- Sorties ----------------
$fichier = Join-Path $Sortie "audit-ad-$horo.csv"
$fichierS = Join-Path $Sortie "audit-ad-$horo-synthese.csv"
$rapport  | Export-Csv -Path $fichier  -NoTypeInformation -Encoding UTF8 -Delimiter ';'
$synthese | Export-Csv -Path $fichierS -NoTypeInformation -Encoding UTF8 -Delimiter ';'
$synthese | Format-Table -AutoSize
Write-Host "$($rapport.Count) constat(s) a examiner -> $fichier"
if ($synthese.Statut -contains 'ERREUR') { Write-Host 'Au moins un controle a echoue : le rapport est INCOMPLET.' -ForegroundColor Red; exit 2 }
