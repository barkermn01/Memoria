<#
.SYNOPSIS
  Compiles MemoriaSigningTest into Memoria.Scripts.MemoriaSigningTest.dll using the REAL, unmodified
  Memoria.Compiler.exe code (its internal Compiler class, driven by reflection) and the same reference set.

  Why a helper: Memoria.Compiler.exe is interactive (Console.Clear/ReadKey) and resolves its reference folder as
  ../../../x64/FF9_Data/Managed/ relative to the working directory, i.e. it expects to run from an installed game
  at <game>/StreamingAssets/Scripts/Compiler/. This script supplies the same inputs without a game install:
    references: mscorlib, System, System.Core, Assembly-CSharp, Memoria.Prime, UnityEngine, XInputDotNetPure
    sources:    <mod>/StreamingAssets/Scripts/Sources/**/*.cs
    output:     <mod>/StreamingAssets/Scripts/Memoria.Scripts.<ModFolderName>.dll
  Defaults: compiler = <repo>/Output/StreamingAssets/Scripts/Compiler/Memoria.Compiler.exe, references = <repo>/References.
  Run from Windows PowerShell 5.1 (.NET Framework), the compiler is a net48 assembly.
#>
param(
  [string]$ModDir = (Join-Path $PSScriptRoot 'MemoriaSigningTest'),
  [string]$CompilerExe = (Join-Path $PSScriptRoot '..\Output\StreamingAssets\Scripts\Compiler\Memoria.Compiler.exe'),
  [string]$ReferencesDir = (Join-Path $PSScriptRoot '..\References')
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Core') { throw 'Run this with Windows PowerShell 5.1 (powershell.exe): the compiler is a .NET Framework assembly.' }
$CompilerExe = (Resolve-Path $CompilerExe).Path
$ReferencesDir = (Resolve-Path $ReferencesDir).Path
$ModDir = (Resolve-Path $ModDir).Path
foreach ($n in 'mscorlib','System','System.Core','Assembly-CSharp','Memoria.Prime','UnityEngine','XInputDotNetPure') {
  if (-not (Test-Path (Join-Path $ReferencesDir "$n.dll"))) { throw "Missing reference $n.dll in $ReferencesDir" }
}
$modName = Split-Path $ModDir -Leaf
$sources = Join-Path $ModDir 'StreamingAssets\Scripts\Sources'
$out = Join-Path $ModDir 'StreamingAssets\Scripts'
$dllName = "Memoria.Scripts.$modName.dll"

# Roslyn and friends sit next to the compiler exe; resolve them from there.
$compDir = Split-Path $CompilerExe
# The handler must not call cmdlets (Join-Path/Test-Path): running them can itself trigger an assembly load,
# which re-enters this handler and ends in a StackOverflowException. Plain .NET calls plus a guard are safe.
$script:resolving = $false
[AppDomain]::CurrentDomain.add_AssemblyResolve({
  param($s, $e)
  if ($script:resolving) { return $null }
  $script:resolving = $true
  try {
    $p = [IO.Path]::Combine($compDir, $e.Name.Split(',')[0] + '.dll')
    if ([IO.File]::Exists($p)) { return [Reflection.Assembly]::LoadFrom($p) } else { return $null }
  } finally { $script:resolving = $false }
})
$asm = [Reflection.Assembly]::LoadFrom($CompilerExe)
$type = $asm.GetType('Memoria.Compiler.Compiler', $true)
$flags = [Reflection.BindingFlags]'Instance,Public,NonPublic'
$compiler = $type.GetConstructors($flags)[0].Invoke(@(($ReferencesDir + '\'), ($sources + '\'), ($out + '\'), $dllName))
try { $type.GetMethod('Compile', $flags).Invoke($compiler, @()) | Out-Null }
catch { throw ("Compilation failed: " + $_.Exception.InnerException) }
Write-Host "Built $(Join-Path $out $dllName)"
