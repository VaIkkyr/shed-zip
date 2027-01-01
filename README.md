<h1>S-Zip <a href="https://www.buymeacoffee.com/Vaikyr"><img src=".github/coffee.svg" align="right" height="36" alt="Buy me a coffee"></a></h1>

Please note that I have lost my job due to AI and I will not be able to continue my work on s-zip for the time being, until I find a new job. 

**Unzip a 100 GB game on a drive with 20 GB free.**

Normally, to unzip something you need room for the archive *and* everything
inside it at the same time. A 100 GB download can need another 100 GB or more
before you can use it.

S-Zip deletes the archive bit by bit as the files come out, giving its space
back to the drive as it goes. So you only need room for the little bit the
files grow once unpacked, plus some spare.

> A real run: a 103.5 GB game archive, on a drive with only 21 GB free.
> Done in about 15 minutes, every file checked and correct.

## Why you'll like it

- **It fits when your drive is almost full.** Before it starts, S-Zip tells you
  how much space you have, how much it needs at most, and how much you will
  have when it is done. No guessing.
- **You can't lose your files.** Close it, crash, lose power: run it again and
  it carries on exactly where it stopped. The archive always holds whatever has
  not come out yet.
- **Every file is checked.** A file's space is only given back once that file
  is out and verified.
- **Keep what you want.** Tick any files or folders to leave them in the
  archive. Everything else comes out and the archive shrinks to just those.
- **Even one huge file works.** If a single file is bigger than all your free
  space, S-Zip frees the archive while that file is still being written
  (zip, RAR 5 and most 7z archives).
- **Packing works the same way.** Compress a folder into an archive while the
  originals are deleted as they go in, so you can pack up a full drive too.
- **It is quick.** Every core of your processor works at once.
- **It opens what you have.** .zip, .7z, .rar and S-Zip's own .szip, including
  multi-part RAR sets, split 7z files and password protected zip, 7z and RAR.
  It just asks for the password.
- **Downloads stay safe.** If the archive came from the internet, every file
  that comes out keeps Windows' "downloaded from the internet" mark, so Windows
  still checks it before running it.
- **Many at once.** Select several archives, right-click, and extract them all,
  each into its own folder.

## How fast

Measured on a regular desktop (Ryzen 5 5500, 32 GB, a budget NVMe SSD). Each
number is the middle of three runs, with the drive left to settle between
runs. The archives were made by the most used free archiver and by RAR itself,
not by S-Zip.

**A game: 337 files, 1.5 GB**

| Archive | S-Zip | S-Zip, freeing space | The other tool |
|---|---|---|---|
| zip | 1.8 s | 1.8 s | 11.0 s |
| 7z | 5.3 s | 5.8 s | 5.2 s |
| rar | 7.4 s | 8.4 s | 7.8 s (RAR's own) |

**20,000 small files, 313 MB**

| Archive | S-Zip | S-Zip, freeing space | The other tool |
|---|---|---|---|
| zip | 2.2 s | 4.3 s | 12.3 s |
| 7z | 3.1 s | 11.3 s | 11.9 s |
| rar | 2.5 s | 3.7 s | 14.0 s (RAR's own) |

Windows' own PowerShell unzip took 7.7 s and 52.0 s for the two zip files.

7z files of big game data come out about level with the other tool; everything
else is faster.

Some archives are slow in every tool. A 7z packed with the older LZMA method
unpacks on one core only (about 40 MB/s here), one packed with PPMd at about
4 MB/s. A nearly full SSD is also slower: the drive above wrote 860 MB/s with
69 GB free, but only 142 MB/s with 15 GB free.

## Install

1. Download `S-Zip-Setup-<version>.exe` from
   [Releases](https://github.com/VaIkkyr/shed-zip/releases).
2. Run it. It installs just for you, with no admin rights needed.

Works on 64-bit Windows 10 and 11. Nothing else to install.

## Use

**From the right-click menu**

Right-click an archive and open the **S-Zip** menu:

- **Extract to "name\", freeing space**: unzips and deletes the archive as it
  goes. This is the one for a nearly full drive. It first asks if you want to
  keep any files in the archive; press **Skip** to take everything out.
- **Extract to "name\"**: a normal unzip. The archive stays.
- **Check free space**: see what it needs before you start.
- **Test archive**: check every file without unpacking anything.

Select several archives and the menu offers **Extract 3 archives to their own
folders** (with or without freeing space) and **Test 3 archives**. They run one
after another, and you get a short list of how each one went.

Right-click files or folders to compress them:

- **Add to "name.szip"**: makes an archive and keeps the originals.
- **Compress to "name.zip", freeing space**: deletes each file once it is
  safely in the archive.

On Windows 11 the S-Zip menu is under **Show more options**.

**From the app**

Open S-Zip from the Start menu and drop an archive on the window (or click
**Open archive**). Tick anything you want to keep in the archive, press
**Extract**, choose **Extract and free space as it goes**, then press
**Extract and delete the archive**. To make an archive, drop files on the
window or click **New archive**.

**If it stops**

Run the same extraction again, into the same folder. S-Zip sees where it was
and carries on.

## Good to know

- The space you need is what the files grow by once unpacked. For games and
  videos that is usually small, for text and documents it can be a lot more.
  S-Zip shows the exact number before it starts.
- RAR files free space too: a single RAR 5 file (solid ones included) and
  multi-part RAR sets, one part at a time. Old RAR 4 files and single RAR files
  with a password extract normally, without freeing space.
- If the folder S-Zip would extract into already has files in it, S-Zip picks a
  new one next to it, like "name (2)".
- `.szip` archives open in any tool that reads 7z.
- Once a day S-Zip asks GitHub whether a newer version is out and says so on
  its home screen. Nothing about you or your files is sent.

## Command line

`szip.exe` is in `%LOCALAPPDATA%\Programs\S-Zip`.

```
szip plan    game.zip              what it needs, changes nothing
szip extract game.zip              extract and delete the archive as it goes
szip extract game.zip --keep saves keep the saves folder in the archive
szip x       game.zip              normal extract, the archive stays
szip x       locked.7z -p "secret" with a password
szip a       backup.szip Photos    make an archive
szip a       backup.zip Photos --move   and delete the originals as they go in
```

Stop any time with Ctrl+C and run the same command again to carry on.

## Uninstall

Settings > Apps > Installed apps > S-Zip > Uninstall.
