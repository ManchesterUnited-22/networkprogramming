Option Explicit

Dim shell, fso, root, source, pythonw, command, rc, status
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)
source = root & "\securemonitor_control.py"
pythonw = root & "\.venv\Scripts\pythonw.exe"

If Not fso.FileExists(source) Then
    MsgBox "Khong tim thay securemonitor_control.py.", vbCritical, "SecureMonitor"
    WScript.Quit 1
End If

shell.CurrentDirectory = root
If fso.FileExists(pythonw) Then
    command = Quote(pythonw) & " -X utf8 " & Quote(source)
Else
    command = "pyw.exe -3 -X utf8 " & Quote(source)
End If

On Error Resume Next
rc = shell.Run(command, 0, False)
status = Err.Number
If status <> 0 And Not fso.FileExists(pythonw) Then
    Err.Clear
    rc = shell.Run("pythonw.exe -X utf8 " & Quote(source), 0, False)
    status = Err.Number
End If
On Error GoTo 0

If status <> 0 Then
    MsgBox "Khong mo duoc Python. Cai Python 3.10+ va bat Python Launcher.", vbCritical, "SecureMonitor"
    WScript.Quit 1
End If

Function Quote(value)
    Quote = Chr(34) & value & Chr(34)
End Function