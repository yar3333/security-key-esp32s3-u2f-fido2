$devs = Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -like '*VID_303A&PID_1001*' }
foreach ($d in $devs) {
  $bus = (Get-PnpDeviceProperty -InstanceId $d.DeviceID -Key 'DEVPKEY_Device_BusReportedDeviceDesc' -ErrorAction SilentlyContinue).Data
  Write-Output ("{0}`n  BusReportedDeviceDesc = {1}" -f $d.DeviceID, $bus)
}
