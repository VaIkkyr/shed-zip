<h1>S-Zip <a href="https://www.buymeacoffee.com/Vaikyr"><img src=".github/coffee.svg" align="right" height="36" alt="Buy me a coffee"></a></h1>

Extract an archive even when your drive is nearly full. S-Zip deletes the
archive as the files come out, so a 100 GB archive does not need another
100 GB of free space.

A real run: a 103.5 GB game archive came out in about 15 minutes on a drive
with only 21 GB free, and every file matched its checksum.

- Extract and free space as it goes, or extract and keep the archive
- Works even when one file is bigger than all the free space left (zip and most 7z archives)
- Pick files to keep in the archive
- Compress files and folders, also while deleting them as they go in
- Opens .szip, .zip, .7z and .rar
- Every file is checked before the archive gives up its space
- Nothing is lost if it stops halfway, even after a crash: run it again and it carries on where it left off

## Speed

Extracting while the archive shrinks, on a Ryzen 5 5500 with an NVMe drive:

| Archive | Time |
|---|---|
| 20,000 small files, 400 MB, zip | 5.5 s |
| The same 20,000 files, 7z | 19.5 s |
| 6 big files, 480 MB, zip | 1 s |

Small files got a lot faster in the latest version: the zip went from 22.9 s
to 5.5 s, the 7z from 45.3 s to 19.5 s.

Compared with the most used archive tool, on a normal extract and compress:

| Test | Other tool | S-Zip |
|---|---|---|
| Compress big files (3 GB game, 320 files) | 60 s | 45 s |
| Extract big files (3 GB game, 320 files) | 49 s | 27 s |
| Compress small files (3 GB, 49,000 files) | 43 s | 39 s |

How:

- Every core works, on compressing and on extracting
- Big files are split into pieces that are compressed and extracted at the same time
- Data that will not shrink, like video and game files, is stored as it is instead of being compressed for nothing
- Each core reads its own part of the archive, so no core waits for another
- Files are written straight to their own names, with no rename step per file
- The archive is cut in a few big steps, not once per file
- A big file hands its space back to the drive while it is still being written
