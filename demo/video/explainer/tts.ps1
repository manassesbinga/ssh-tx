# Generates the narration with ElevenLabs (text-to-speech with character timestamps).
# Usage:  $env:ELEVENLABS_API_KEY = '<key>'; .\demo\video\explainer\tts.ps1
# Writes audio/<scene>.mp3 and audio/<scene>.json (character alignment, used for captions).
# The key is read from the environment only; it is never written to disk.
$ErrorActionPreference = 'Stop'
if (-not $env:ELEVENLABS_API_KEY) { throw 'Set ELEVENLABS_API_KEY first.' }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfg = [IO.File]::ReadAllText((Join-Path $here 'narration.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
$out = Join-Path $here 'audio'
New-Item -ItemType Directory -Force $out | Out-Null
$headers = @{ 'xi-api-key' = $env:ELEVENLABS_API_KEY; 'Accept' = 'application/json' }
foreach ($s in $cfg.scenes) {
  if ($args -and ($args -notcontains $s.id)) { continue }
  $body = @{
    text = $s.text
    model_id = $cfg.model_id
    voice_settings = @{ stability = 0.5; similarity_boost = 0.8; style = 0.15; use_speaker_boost = $true; speed = 1.0 }
  } | ConvertTo-Json -Depth 4
  $uri = "https://api.elevenlabs.io/v1/text-to-speech/$($cfg.voice_id)/with-timestamps?output_format=mp3_44100_128"
  $r = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body))
  [IO.File]::WriteAllBytes((Join-Path $out "$($s.id).mp3"), [Convert]::FromBase64String($r.audio_base64))
  $align = @{ text = $s.text; alignment = $r.alignment } | ConvertTo-Json -Depth 5 -Compress
  [IO.File]::WriteAllText((Join-Path $out "$($s.id).json"), $align, (New-Object Text.UTF8Encoding($false)))
  "generated $($s.id)"
}
