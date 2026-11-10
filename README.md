<h1>S-Zip <a href="https://www.buymeacoffee.com/Vaikyr"><img src=".github/coffee.svg" align="right" height="36" alt="Buy me a coffee"></a></h1>

Extract an archive even when your drive is nearly full. S-Zip deletes the
archive as the files come out, so a 100 GB archive does not need another
100 GB of free space.

- Extract and free space as it goes, or extract and keep the archive
- Pick files to keep in the archive
- Compress files and folders, also while deleting them as they go in
- Opens .szip, .zip, .7z and .rar
- Nothing is lost if it stops: run it again to carry on

## Why it is faster than other archive tools

Measured against the most used archive tool:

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