# A window with a field for a name and one for a password, for the checks.
Add-Type -AssemblyName System.Windows.Forms
$form = New-Object Windows.Forms.Form -Property @{ Text = 'Sign in'; Width = 320; Height = 180 }
$name = New-Object Windows.Forms.TextBox -Property @{ Text = 'Anna'; Top = 20; Left = 20; Width = 240; AccessibleName = 'Name' }
$code = New-Object Windows.Forms.TextBox -Property @{ Text = 'hunter2'; Top = 60; Left = 20; Width = 240; AccessibleName = 'Code'; UseSystemPasswordChar = $true }
$form.Controls.AddRange(@($name, $code))
[Windows.Forms.Application]::Run($form)
