#Requires -Version 5.1
# Shared checks before elevated enrollment or removal.

function Assert-AgentDirectory {
    param([Parameter(Mandatory = $true)][string]$LiteralPath, [switch]$Private)
    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular directory at $LiteralPath"
    }
    $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
    $sidType = [Security.Principal.SecurityIdentifier]
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    if ($acl.GetOwner($sidType).Value -notin $trusted) {
        throw "Untrusted owner at $LiteralPath. Review this directory manually."
    }
    if ($Private) {
        if (-not $acl.AreAccessRulesProtected) { throw "Inherited permissions at $LiteralPath" }
        $granted = @()
        foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            if ($rule.IdentityReference.Value -notin $trusted) { throw "Unexpected grant at $LiteralPath" }
            $flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            $full = [Security.AccessControl.FileSystemRights]::FullControl
            if (($rule.FileSystemRights -band $full) -eq $full -and
                ($rule.InheritanceFlags -band $flags) -eq $flags -and $rule.PropagationFlags -eq 'None') {
                $granted += $rule.IdentityReference.Value
            }
        }
        foreach ($sid in $trusted) {
            if ($sid -notin $granted) { throw "Missing private access grant at $LiteralPath" }
        }
    }
}

function Initialize-AgentDirectory {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl',
                'ContainerInherit, ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
        }
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [IO.Directory]::CreateDirectory($LiteralPath, $acl) | Out-Null
        } else {
            [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($LiteralPath), $acl)
        }
    }
    Assert-AgentDirectory -LiteralPath $LiteralPath -Private
}

function Assert-AgentTree {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing link at $LiteralPath" }
    if ($item.PSIsContainer) {
        foreach ($child in (Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop)) {
            Assert-AgentTree -LiteralPath $child.FullName
        }
    }
}
