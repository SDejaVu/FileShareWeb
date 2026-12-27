; FileShare Web — установщик для Windows 10/11 (x64)
Unicode true
SetCompressor /SOLID lzma

!define APP      "FileShare Web"
!define VER      "1.4.0"
!define SVC      "FileShareWeb"
!define UNINST   "Software\Microsoft\Windows\CurrentVersion\Uninstall\FileShareWeb"

!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

; Иконка видеосервера: установщик, удаление, ярлыки и запись в «Установке и удалении программ»
!define MUI_ICON "..\assets\icon.ico"
!define MUI_UNICON "..\assets\icon.ico"
Icon "..\assets\icon.ico"
UninstallIcon "..\assets\icon.ico"

Name "${APP} ${VER}"
OutFile "FileShareWeb-Setup-${VER}.exe"
InstallDir "$PROGRAMFILES64\FileShareWeb"
InstallDirRegKey HKLM "${UNINST}" "InstallLocation"
RequestExecutionLevel admin
ShowInstDetails show
BrandingText "${APP} ${VER}"

VIProductVersion "${VER}.0"
VIAddVersionKey /LANG=1049 "ProductName" "${APP}"
VIAddVersionKey /LANG=1049 "FileDescription" "Установщик ${APP}"
VIAddVersionKey /LANG=1049 "FileVersion" "${VER}"
VIAddVersionKey /LANG=1049 "LegalCopyright" "Губанов Вадим"

Var Upgrade
Var hPort
Var hAdmPort
Var hPass
Var hPass2
Var hRemote
Var hShare
Var Port
Var AdmPort
Var Pass
Var Remote
Var ShareDir
Var AdminURL
Var hHttpsOn
Var hDomain
Var hEmail
Var HttpsOn
Var Domain
Var Email
Var HttpsWasOn

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "Будет установлен файловый веб-сервер: анонимный доступ к выбранным папкам только для чтения, веб-панель с текущими подключениями и загрузками, история подключений.$\r$\n$\r$\nСервер работает как служба Windows и запускается вместе с компьютером. Для доступа из интернета можно включить HTTPS с бесплатным сертификатом Let's Encrypt (встроенный Caddy).$\r$\n$\r$\nНажмите «Далее» для продолжения."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom SettingsPage SettingsLeave
Page custom HttpsPage HttpsLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "Установка завершена"
!define MUI_FINISHPAGE_TEXT "Служба «${APP}» установлена и запущена.$\r$\n$\r$\nДобавить папки, посмотреть подключения и историю можно в панели управления (ярлык в меню «Пуск»).$\r$\n$\r$\nЕсли включён HTTPS, состояние сертификата смотрите в панели: «Настройки» → «HTTPS»."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Открыть панель управления"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenAdmin
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Требуется 64-разрядная Windows 10 или новее."
    Abort
  ${EndIf}
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONEXCLAMATION|MB_OKCANCEL "Программа рассчитана на Windows 10 и новее. Продолжить?" IDOK +2
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $Port "8080"
  StrCpy $AdmPort "8090"
  StrCpy $Remote "0"
  StrCpy $Upgrade "0"
  StrCpy $HttpsOn "0"
  StrCpy $HttpsWasOn "0"
  ${If} ${FileExists} "$APPDATA\FileShareWeb\config.json"
    StrCpy $Upgrade "1"
    ; текущие настройки HTTPS (команда httpsinfo есть с версии 1.4)
    ${If} ${FileExists} "$INSTDIR\fileshare.exe"
      nsExec::ExecToStack '"$INSTDIR\fileshare.exe" httpsinfo enabled'
      Pop $0
      Pop $1
      ${If} $0 == "0"
        ${If} $1 == "1"
          StrCpy $HttpsWasOn "1"
          StrCpy $HttpsOn ${BST_CHECKED}
        ${EndIf}
        nsExec::ExecToStack '"$INSTDIR\fileshare.exe" httpsinfo domain'
        Pop $0
        Pop $Domain
        nsExec::ExecToStack '"$INSTDIR\fileshare.exe" httpsinfo email'
        Pop $0
        Pop $Email
      ${EndIf}
    ${EndIf}
  ${EndIf}
FunctionEnd

Function SettingsPage
  ${If} $Upgrade == "1"
    Abort ; обновление: настройки уже есть, страницу пропускаем
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "Параметры сервера" "Порты, пароль панели управления и первая общая папка"
  nsDialogs::Create 1018
  Pop $0

  ${NSD_CreateLabel} 0 0 45% 12u "Порт для раздачи файлов:"
  ${NSD_CreateNumber} 47% 0 20% 12u "$Port"
  Pop $hPort
  ${NSD_CreateLabel} 0 18u 45% 12u "Порт панели управления:"
  ${NSD_CreateNumber} 47% 18u 20% 12u "$AdmPort"
  Pop $hAdmPort

  ${NSD_CreateLabel} 0 40u 45% 12u "Пароль администратора (логин admin):"
  ${NSD_CreatePassword} 47% 40u 53% 12u ""
  Pop $hPass
  ${NSD_CreateLabel} 0 58u 45% 12u "Повтор пароля:"
  ${NSD_CreatePassword} 47% 58u 53% 12u ""
  Pop $hPass2
  ${NSD_CreateCheckbox} 0 76u 100% 12u "Разрешить вход в панель с других компьютеров сети"
  Pop $hRemote

  ${NSD_CreateLabel} 0 98u 100% 12u "Папка, к которой будет открыт доступ (можно добавить ещё в панели):"
  ${NSD_CreateDirRequest} 0 112u 78% 12u "$ShareDir"
  Pop $hShare
  ${NSD_CreateBrowseButton} 80% 111u 20% 14u "Обзор..."
  Pop $0
  ${NSD_OnClick} $0 OnBrowse

  ${NSD_CreateLabel} 0 132u 100% 20u "Доступ к папке — анонимный и только на чтение. В брандмауэре Windows будет открыт порт раздачи (и порт панели, если разрешён вход из сети)."
  Pop $0
  nsDialogs::Show
FunctionEnd

Function OnBrowse
  ${NSD_GetText} $hShare $0
  nsDialogs::SelectFolderDialog "Выберите папку для общего доступа" "$0"
  Pop $0
  ${If} $0 != "error"
    ${NSD_SetText} $hShare "$0"
  ${EndIf}
FunctionEnd

Function SettingsLeave
  ${NSD_GetText} $hPort $Port
  ${NSD_GetText} $hAdmPort $AdmPort
  ${NSD_GetText} $hPass $Pass
  ${NSD_GetText} $hPass2 $0
  ${NSD_GetState} $hRemote $Remote
  ${NSD_GetText} $hShare $ShareDir

  ${If} $Port < 1
  ${OrIf} $Port > 65535
  ${OrIf} $AdmPort < 1
  ${OrIf} $AdmPort > 65535
    MessageBox MB_ICONEXCLAMATION "Порт должен быть числом от 1 до 65535."
    Abort
  ${EndIf}
  ${If} $Port == $AdmPort
    MessageBox MB_ICONEXCLAMATION "Порты раздачи и панели должны различаться."
    Abort
  ${EndIf}
  StrLen $1 $Pass
  ${If} $1 < 6
    MessageBox MB_ICONEXCLAMATION "Пароль администратора должен быть не короче 6 символов."
    Abort
  ${EndIf}
  ${If} $Pass != $0
    MessageBox MB_ICONEXCLAMATION "Пароли не совпадают."
    Abort
  ${EndIf}
  ${If} $ShareDir != ""
  ${AndIfNot} ${FileExists} "$ShareDir\*.*"
    MessageBox MB_ICONEXCLAMATION "Папка не найдена:$\r$\n$ShareDir"
    Abort
  ${EndIf}
FunctionEnd

Function HttpsPage
  !insertmacro MUI_HEADER_TEXT "HTTPS (необязательно)" "Бесплатный сертификат Let's Encrypt для доступа из интернета"
  nsDialogs::Create 1018
  Pop $0

  ${NSD_CreateCheckbox} 0 0 100% 12u "Включить HTTPS (встроенный Caddy получит и будет продлевать сертификат)"
  Pop $hHttpsOn
  ${If} $HttpsOn == ${BST_CHECKED}
    ${NSD_Check} $hHttpsOn
  ${EndIf}
  ${NSD_OnClick} $hHttpsOn HttpsToggle

  ${NSD_CreateLabel} 0 22u 40% 12u "Доменное имя:"
  Pop $0
  ${NSD_CreateText} 42% 20u 58% 12u "$Domain"
  Pop $hDomain
  ${NSD_CreateLabel} 0 40u 40% 12u "E-mail (необязательно):"
  Pop $0
  ${NSD_CreateText} 42% 38u 58% 12u "$Email"
  Pop $hEmail

  ${NSD_CreateLabel} 0 60u 100% 80u "Что нужно для получения сертификата:$\r$\n• доменное имя (например, files.example.ru) указывает на внешний IP роутера;$\r$\n• на роутере внешние порты 443 и 80 проброшены на порты 443 и 80 этого компьютера (не на порт раздачи!);$\r$\n• порты 443 и 80 на этом компьютере не заняты (IIS, Skype и т.п.).$\r$\nБрандмауэр Windows настраивается автоматически. Включить, выключить или сменить домен можно позже в панели: «Настройки» → «HTTPS»."
  Pop $0
  Call HttpsUpdate
  nsDialogs::Show
FunctionEnd

Function HttpsToggle
  Pop $0
  Call HttpsUpdate
FunctionEnd

Function HttpsUpdate
  ${NSD_GetState} $hHttpsOn $0
  ${If} $0 == ${BST_CHECKED}
    EnableWindow $hDomain 1
    EnableWindow $hEmail 1
  ${Else}
    EnableWindow $hDomain 0
    EnableWindow $hEmail 0
  ${EndIf}
FunctionEnd

Function HttpsLeave
  ${NSD_GetState} $hHttpsOn $HttpsOn
  ${NSD_GetText} $hDomain $Domain
  ${NSD_GetText} $hEmail $Email
  ${If} $HttpsOn == ${BST_CHECKED}
    Push $Domain
    Call CheckDomain
    Pop $0
    ${If} $0 != "ok"
      MessageBox MB_ICONEXCLAMATION "Неверное доменное имя: «$Domain»$\r$\nУкажите только имя, без http:// и порта, например files.example.ru"
      Abort
    ${EndIf}
    ${If} $Upgrade != "1"
      ${If} $Port == "443"
      ${OrIf} $Port == "80"
        MessageBox MB_ICONEXCLAMATION "Порт $Port нужен для HTTPS. Вернитесь назад и укажите другой порт раздачи (например, 8080)."
        Abort
      ${EndIf}
    ${EndIf}
  ${EndIf}
FunctionEnd

; CheckDomain: на стеке имя -> на стеке "ok" или "bad"
Function CheckDomain
  Exch $R0
  Push $R1
  Push $R2
  Push $R3
  StrCpy $R3 "0"
  StrCpy $R1 0
  ${Do}
    StrCpy $R2 $R0 1 $R1
    ${If} $R2 == ""
      ${Break}
    ${EndIf}
    ${If} $R2 == "."
      ${If} $R3 == "0"
        StrCpy $R3 "1"
      ${EndIf}
    ${ElseIf} $R2 == "/"
    ${OrIf} $R2 == ":"
    ${OrIf} $R2 == " "
    ${OrIf} $R2 == "@"
      StrCpy $R3 "x"
      ${Break}
    ${EndIf}
    IntOp $R1 $R1 + 1
  ${Loop}
  ${If} $R3 == "1"
    StrCpy $R0 "ok"
  ${Else}
    StrCpy $R0 "bad"
  ${EndIf}
  Pop $R3
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

Section "FileShare Web" SecMain
  SectionIn RO
  SetRegView 64
  SetShellVarContext all

  DetailPrint "Остановка службы (если запущена)..."
  nsExec::Exec '"$SYSDIR\sc.exe" stop ${SVC}'
  Pop $0
  Sleep 2000
  ; на всякий случай завершить Caddy, запущенный из папки программы
  nsExec::Exec `powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Process caddy -ErrorAction SilentlyContinue | Where-Object { $$_.Path -eq '$INSTDIR\caddy.exe' } | Stop-Process -Force"`
  Pop $0

  SetOutPath "$INSTDIR"
  File "fileshare.exe"
  File "caddy.exe"
  File "CADDY-LICENSE.txt"
  File "README.txt"
  File "/oname=icon.ico" "..\assets\icon.ico"
  File "ffmpeg.exe"
  File "FFMPEG-LICENSE.txt"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; параметры для первой установки
  StrCpy $1 ""
  ${If} $Upgrade != "1"
    InitPluginsDir
    FileOpen $2 "$PLUGINSDIR\pw.txt" w
    FileWriteUTF16LE /BOM $2 "$Pass"
    FileClose $2
    StrCpy $1 '-port $Port -admin-port $AdmPort -password-file "$PLUGINSDIR\pw.txt"'
    ${If} $Remote == ${BST_CHECKED}
      StrCpy $1 '$1 -admin-remote'
    ${EndIf}
    ${If} $ShareDir != ""
      StrCpy $1 '$1 -share "$ShareDir"'
    ${EndIf}
  ${EndIf}

  ; HTTPS (Caddy + Let's Encrypt)
  ${If} $HttpsOn == ${BST_CHECKED}
    StrCpy $1 '$1 -https-domain "$Domain"'
    ${If} $Email != ""
      StrCpy $1 '$1 -https-email "$Email"'
    ${EndIf}
  ${ElseIf} $HttpsWasOn == "1"
    StrCpy $1 '$1 -https-off'
  ${EndIf}

  DetailPrint "Установка и запуск службы..."
  nsExec::ExecToLog '"$INSTDIR\fileshare.exe" install $1'
  Pop $0
  Delete "$PLUGINSDIR\pw.txt"
  ${If} $0 != "0"
    MessageBox MB_ICONEXCLAMATION "Не удалось запустить службу (код $0).$\r$\nПодробности — в окне установки и в файле$\r$\n$APPDATA\FileShareWeb\service.log"
  ${EndIf}

  ; адрес панели — из настроек
  nsExec::ExecToStack '"$INSTDIR\fileshare.exe" adminurl'
  Pop $0
  Pop $AdminURL
  ${If} $AdminURL == ""
    StrCpy $AdminURL "http://127.0.0.1:8090/"
  ${EndIf}

  CreateDirectory "$SMPROGRAMS\${APP}"
  WriteINIStr "$SMPROGRAMS\${APP}\Панель управления.url" "InternetShortcut" "URL" "$AdminURL"
  WriteINIStr "$SMPROGRAMS\${APP}\Панель управления.url" "InternetShortcut" "IconFile" "$INSTDIR\icon.ico"
  WriteINIStr "$SMPROGRAMS\${APP}\Панель управления.url" "InternetShortcut" "IconIndex" "0"
  CreateShortcut "$SMPROGRAMS\${APP}\Папка с журналами.lnk" "$APPDATA\FileShareWeb"
  CreateShortcut "$SMPROGRAMS\${APP}\Удалить ${APP}.lnk" "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${UNINST}" "DisplayName" "${APP}"
  WriteRegStr HKLM "${UNINST}" "DisplayVersion" "${VER}"
  WriteRegStr HKLM "${UNINST}" "Publisher" "Губанов Вадим"
  WriteRegStr HKLM "${UNINST}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST}" "NoRepair" 1
SectionEnd

Function OpenAdmin
  ExecShell "open" "$AdminURL"
FunctionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  DetailPrint "Удаление службы и правил брандмауэра..."
  nsExec::ExecToLog '"$INSTDIR\fileshare.exe" uninstall'
  Pop $0
  Sleep 1000
  Delete "$INSTDIR\fileshare.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\ffmpeg.exe"
  Delete "$INSTDIR\FFMPEG-LICENSE.txt"
  Delete "$INSTDIR\caddy.exe"
  Delete "$INSTDIR\CADDY-LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  RMDir /r "$SMPROGRAMS\${APP}"
  DeleteRegKey HKLM "${UNINST}"
  MessageBox MB_YESNO|MB_ICONQUESTION "Удалить также настройки и историю подключений?$\r$\n($APPDATA\FileShareWeb)" /SD IDNO IDNO +2
  RMDir /r "$APPDATA\FileShareWeb"
SectionEnd
