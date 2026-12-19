@{
    # Script module or binary module file associated with this manifest.
    RootModule             = 'MobileManager.psm1'

    # Version number of this module.
    ModuleVersion          = '1.0.0'

    # Supported PSEditions
    CompatiblePSEditions   = @('Desktop', 'Core')

    # ID used to uniquely identify this module
    GUID                   = '85f01ed9-1c84-4ef0-a6cf-741c38e915d1'

    # Author of this module
    Author                 = 'Alexander Chin-Lenn'

    # Description of the functionality provided by this module
    Description            = 'Module for managing mobile deployments, GPO ACL assignments, and scheduled tasks.'

    # Functions to export from this module (keep internal helpers hidden)
    FunctionsToExport      = @(
        'Get-MobileData',
        'Get-MobileOverview',
        'Set-MobileGpoPermission',
        'New-KeytabBase64',
        'Register-MobileDeployment',
        'UnRegister-Deployment',
        'Remove-MobileDeployment',
        'Add-MobileAdmins',
        'Remove-MobileAdmins',
        'New-MobileDeployment'
        'Write-MobileFile'
        'Set-MobileConfig'
        'Show-MobileRunLog'
        'Invoke-MobileScan'
    )

    # Cmdlets, Variables, and Aliases to export
    CmdletsToExport        = @()
    VariablesToExport      = @()
    AliasesToExport        = @()

    # Private data for default configuration paths (can be overridden at runtime)
    PrivateData            = @{
        PSData = @{
            DefaultConfig = @{
                GpoId          = '00000000-0000-0000-0000-000000000000'
                SmbUserName    = 'mobile-smb-access'
                sshKeyName     = 'deployer'
                certName       = 'deployer'
                fallbackPass    = 'MeowMeow123!@#'
                mobileOU        = 'Labusers' 
                curLuks         = 'defaultLuks123!@#'
                encryptionPin     = 'defaultPin123!@#'
                adminRoot = "C:\TEMP"
                nfsHomeRoot   = "C:\TEMP\"

                # AV scan policy. Keep this key and endpoint paths stable across command renames.
                Preflight = @{
                    DefinitionMaxAgeDays = 30
                    ScanTimeoutMinutes = 240
                    WindowsScanStateDirectory = '' # Defaults to ProgramData\Mobiles\Preflight.
                    LinuxScanStateDirectory = '/var/log/mobiles/preflight'
                    LinuxToolDirectories = @('/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin')
                    WindowsScanPaths = @('C:')
                    LinuxScanPaths = @('/')
                    SymantecScanName = '' # Optional existing SEP administrator/local scan.
                    SymantecScanExecutable = '' # Optional custom DoScan.exe installation path.
                }

                # Remove names to disable optional tasks. Execution uses the safe
                # order defined by the module, regardless of list order here.
                DeploymentTasks = @{
                    Windows = @{
                        Provisioning = @('Users', 'PasswordExpiry', 'Groups', 'BitLocker')
                        Scheduled = @('LogArchiver', 'PostDeploy')
                        PostDeployment = @('UserRights')
                    }
                    Linux = @{
                        Provisioning = @('CreateDirectory', 'Luks', 'AddUsers')
                    }
                }

            }
        }
    }
}
