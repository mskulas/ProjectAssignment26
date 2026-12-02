class CheckScripts:
    @staticmethod
    def GetNetFirewallProfile():
        return """
        $profiles = Get-NetFirewallProfile
        $profiles | ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name
                Enabled = $_.Enabled
                DefaultInboundAction = $_.DefaultInboundAction
                DefaultOutboundAction = $_.DefaultOutboundAction
                AllowInboundRules = $_.AllowInboundRules
                AllowLocalFirewallRules = $_.AllowLocalFirewallRules
                AllowLocalIPsecRules = $_.AllowLocalIPsecRules
                AllowUserApps = $_.AllowUserApps
                AllowUserPorts = $_.AllowUserPorts
            }
        } | ConvertTo-Json -Depth 3
        """
    @staticmethod
    def GetTPM():
        return """
        $tpm = Get-Tpm
        if ($tpm) {
            [PSCustomObject]@{
                TpmPresent = $tpm.TpmPresent
                TpmReady = $tpm.TpmReady
                TpmEnabled = $tpm.TpmEnabled
                TpmActivated = $tpm.TpmActivated
            } | ConvertTo-Json -Depth 3
        } else {
            Write-Output "TPM not found"
        }
        """
    @staticmethod
    def CheckUserPrivileges():
        return """
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($user)
        $isAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        [PSCustomObject]@{
            UserName = $user.Name
            IsAdmin = $isAdmin
        } | ConvertTo-Json -Depth 3
        """
    @staticmethod
    def CheckForMissingUpdates():
        return """
        $updateSession = New-Object -ComObject Microsoft.Update.Session
        $updateSearcher = $updateSession.CreateUpdateSearcher()
        $searchResult = $updateSearcher.Search("IsInstalled=0 and Type='Software'")
        $updates = $searchResult.Updates | ForEach-Object {
            [PSCustomObject]@{
                Title = $_.Title
                Description = $_.Description
                KBArticleIDs = $_.KBArticleIDs -join ", "
                IsDownloaded = $_.IsDownloaded
                IsHidden = $_.IsHidden
            }
        }
        $updates | ConvertTo-Json -Depth 3
        """
    @staticmethod
    def GetLoggingConfig():
        return """
        $logConfig = Get-EventLog -LogName System -Newest 1
        [PSCustomObject]@{
            LogName = $logConfig.Log
            Source = $logConfig.Source
            EntryType = $logConfig.EntryType
            TimeGenerated = $logConfig.TimeGenerated
            Message = $logConfig.Message
        } | ConvertTo-Json -Depth 3
        """
    @staticmethod
    def GetSystemEncryptionStatus():
        return """
        $bitlockerStatus = Get-BitLockerVolume | Select-Object -Property MountPoint, VolumeStatus, EncryptionPercentage
        $bitlockerStatus | ConvertTo-Json -Depth 3
        """
    @staticmethod
    def GetLocalUserSettings():
        return """
        $users = Get-LocalUser | ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name
                Enabled = $_.Enabled
                Description = $_.Description
                LastLogon = $_.LastLogon
                PasswordRequired = $_.PasswordRequired
                PasswordChangeable = $_.PasswordChangeable
                PasswordExpires = $_.PasswordExpires
            }
        }
        $users | ConvertTo-Json -Depth 3
        """