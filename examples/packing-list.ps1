# A small window to try winhand on: powershell -ExecutionPolicy Bypass -File examples\packing-list.ps1
# It saves nothing. Close its window to end it.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form -Property @{ Text = 'Packing list'; ClientSize = '360,260'; StartPosition = 'CenterScreen' }
$field = New-Object System.Windows.Forms.TextBox -Property @{ AccessibleName = 'New item'; Location = '20,20'; Width = 230 }
$add = New-Object System.Windows.Forms.Button -Property @{ Text = 'Add'; Location = '260,18' }
$packed = New-Object System.Windows.Forms.Label -Property @{ Location = '20,225'; AutoSize = $true }
$boxes = New-Object System.Collections.ArrayList

$count = { $packed.Text = '{0} of {1} packed' -f @($boxes | Where-Object Checked).Count, $boxes.Count }
$insert = {
    param($name)
    $box = New-Object System.Windows.Forms.CheckBox -Property @{ Text = $name; AutoSize = $true; Location = "20,$(60 + 28 * $boxes.Count)" }
    $box.Add_CheckedChanged({ & $count })
    [void]$boxes.Add($box)
    $form.Controls.Add($box)
    & $count
}
$add.Add_Click({
    if ($field.Text) { & $insert $field.Text; $field.Text = '' }
})

$form.Controls.AddRange(@($field, $add, $packed))
'Tent', 'Rain jacket', 'Headlamp' | ForEach-Object { & $insert $_ }
$boxes[0].Checked = $true
[void]$form.ShowDialog()
