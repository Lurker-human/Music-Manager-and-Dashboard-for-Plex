# CrateLens for Plex 2.0.0

With the support of Claude, I have built the music player of my dreams, and I would now like to share the result with the community.

CrateLens for Plex is a free, unofficial tool (Python, no extra packages, optional Windows program) for your own Plex Media Server. It runs locally on your computer and adds a player, a statistics dashboard, a fast library browser, playlist and collection tools and a tool for finding new releases on top of your Plex music library. It is tested with libraries of hundreds of thousands of tracks.

## The player

A full-screen Now Playing view with the cover as a vinyl record, the participating artists, the queue and a miniplayer, all inside your own library.

![Now Playing](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/05_Now_Playing_Vinyl.png)

- **Now Playing:** full-screen view with the cover shown as a vinyl record if you like. The participating artists are listed with their role; artists who are not in your library open the search for new releases.
- **Queue:** shows the remaining time, remembers itself between sessions, accepts tracks by search ("Queue next" or "Queue last") and can be reordered by drag and drop.
- **Miniplayer:** the same view in a small window.
- **Plays like a real player:** queue, "up next", seek and volume. It reports "now playing" to Plex and counts each play once, also when Plexamp runs in parallel.
- **Click behavior:** a click on a track title plays or queues that track ("Next", "At end" or "Now", switchable in the player bar); the clock icon opens its play history; a right-click lists similar tracks.
- **Ratings in the player bar** and in the queue (half stars, written to Plex).
- **Sleep timer** (30 to 180 minutes or after the queue) with the time left, optionally finishing the current track and shutting down the computer afterwards.
- **Mixes and shuffle:** random mix tiles for the time of day and the season, and "Play randomly" for any playlist.
- **Vinyl scrobbling:** count a track or a whole album as played in Plex without playing audio.

## Home

Your listening at a glance: My Musical Journey, your playlists, new releases, the most played releases and tracks (with rating, plays and quick play and queue buttons) and your top artists. Rotations for the time of day and the season each start with a random mix tile (for example "Coffee & Crates" in the morning). With Smart Collections named "New releases", "Favorite albums" or "Anniversaries" (sort order: random) you also get rotating suggestions; if one is missing, a short guide shows how to create it.

![Home](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/01_Home_Page.png)

## My Musical Journey

Your listening year as a picture you can share. For every calendar year with at least 200 plays, CrateLens builds a review page with key figures, your top artists, releases and tracks (overall, for new releases of the year, and for every release decade) and a weekday × hour heat map. One click exports it as a JPG in dark or light theme: as a wide page, as a poster, or as one of two square pictures for Instagram or TikTok (top 3 artists, releases and tracks, or the listening heat map). This is the export of my own 2026:

![My Musical Journey](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/docs/musical-journey.jpg)

## Library

Fast search, filters and sorting over very large libraries, with artist and album pages, ratings and albums grouped by version. Artist pages show years active, play and release counts, the most played releases and tracks, then all releases by type (albums, EPs, singles, "Appears on", and more), similar artists and frequent collaborations, as lists or as rows. Album pages show the tracks with duration, rating and plays, the featured artists, singles that contain tracks of the album and related releases such as a deluxe or live version.

![Artist page](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/03_Artist_View.png)

![Album page](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/04_Album_View.png)

In CrateLens you can merge artists and give them aliases (another spelling, a former stage name) without changing anything in Plex. Duos such as "A & B" can be marked "never split". A list of participants who have no entry of their own in your library shows whom you might still want to look for.

## Statistics

Plays, listening time, artists, tracks, albums and plays per day, with ranked lists for artists, albums and tracks. Set a period or release years, filter by genre or user and choose the length of the rankings. Charts show plays per month, genres, release decades and a weekday × time-of-day heat map. Hide entries you do not want counted, send a track ranking to Plex as a playlist, and export any list as CSV for Excel, R or SPSS.

![Statistics](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/02_Statistics.png)

## Playlist import

Imports m3u, m3u8, pls, xspf, wpl and plain text lists (txt, csv). For lines that contain a file path you describe the pattern once, for example `D:/Musik/{albumartist}/{album}/{track} {artist} - {title}.mp3`, and the preview shows how every line is read and whether the track was found in your library. Ambiguous matches can be resolved by choosing a version, and tracks that are not found can be searched in the same window; both choices are remembered for later imports. Aliases and merged artists count as their main artist.

![Playlist import](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/06_Playlist_Import.png)

## New releases

Checks your most played artists (top 50, top 200, or everyone with at least 20 plays in the last two months) against MusicBrainz, Deezer and iTunes and lists releases that are missing from your library, newest first. Recent releases are marked, and a differing track count is flagged (for example a deluxe version). "Open" goes to the first available source. Entries you do not want to see can be ignored. The services are throttled, so a large check takes a few minutes. Nothing is changed in Plex.

![New releases](https://raw.githubusercontent.com/Lurker-human/cratelens-for-plex/main/screenshots/07_New_Release_Search.png)

## More highlights

- **Similar tracks:** a right-click on any track title lists the most similar tracks from Plex's sound analysis, with play, history and a plus for your playlists.
- **Release types, sorted by hand if needed:** fix a wrong album type with two clicks; your choices can be transferred to Plex.
- **Artist pictures and album covers:** a right-click on any picture, in every view, lets you change it using Plex, Deezer, TheAudioDB or your own image.
- **Playlists and collections:** create and edit them (name, description, picture) in the app, reorder, add items from anywhere with a plus that opens right next to the click; smart playlists and collections link to the Plex Web App for their rules.
- **History tools:** see and delete individual plays, fetch plays missed by other clients, transfer plays from old to renamed tracks, and find artist duplicates to ignore or merge in Plex.
- **Dark and light theme** with pink gradients, and back/forward navigation with your mouse side buttons.

**Getting it:** the Releases section has the Windows program as a ZIP (unsigned, so Windows may show a warning). If you prefer to run it from source, you need Python 3; the .py file, the app icon and a .bat file to build the program yourself are in the repository.

**Download and source (MIT license):** https://github.com/Lurker-human/CrateLens-for-Plex

**Updating:** the program now comes as a ZIP with a folder (`CrateLens_for_Plex.exe` plus a `_internal` folder). Extract the ZIP into the folder where your old `.exe` was. Your settings, sign-in and loaded data stay in the `Music_Manager_Data` folder, which the new program finds automatically.

This is an unofficial community tool, not affiliated with or endorsed by Plex. CrateLens itself writes nothing to your music files, but some functions (such as deleting history entries or transferring album types) change data in Plex, so please make a backup first. I'd love to hear your feedback!

## Setup and privacy
- Sign in with Plex in your browser or enter server address and token; the server is found automatically.
- Everything runs on your computer. Your Plex server is always contacted. Further public services are used only for the features that need them: Deezer's and TheAudioDB's public search with the artist name when you open the artist-picture picker, and MusicBrainz, Deezer and iTunes when you search for new releases (artist names and album titles). No key or account is needed for any of them.
- "Stay signed in" stores the token encrypted with your Windows account (on other systems as plain text in the data folder). All data lives in one folder, shown in the program window.
- The first start reads your complete play history and library once; afterwards only new plays and tracks are loaded.
- Start the .py file with a double-click or build a Windows program with the included .bat file.
- **Virus scanner warnings:** the exe is not code-signed and is built with PyInstaller, so a few machine-learning scanners (for example Microsoft Defender, SentinelOne or CrowdStrike) can flag it as suspicious, although the large signature-based scanners find nothing. This is a known false positive of such builds. The source code is open, you can build the program yourself with the included `.bat`, and the SHA-256 checksum of the ZIP is given in the release notes of each release.
- **Renamed:** formerly "Music Manager and Dashboard for Plex". Same program; the data folder keeps its name `Music_Manager_Data`, so settings and sign-in carry over.

## Which tags CrateLens uses
CrateLens reads everything through Plex and never writes tags or touches your music files. The more complete and consistent your tags are, the more of the app comes to life:

| Tag | Used for | If it is missing |
|---|---|---|
| **Album Artist** | Artist pages and release categories, "Most played releases", "Appears on" | Plex uses the Artist tag |
| **Artist** (track artist) | Play counts of artists, "Most played tracks", "Appears on", "Frequent collaborations", participating artists. Several artists are recognised when separated by `&`, `,`, `;`, `+`, "and"/"und", ` x ` or "feat." | The album artist is used |
| **Title** | Track names; "feat." or "with" in brackets marks taking part artists; recognising the same track on several releases | – |
| **Album** | Grouping tracks into releases, album pages, search | Plex files the tracks under an unknown album |
| **Track and disc number** | Order of the tracks; a single's track 1 links singles and albums | Order by title |
| **Year / release date** | Year and decade filters, My Musical Journey, "Latest release", release order | Tracks without a year are left out of a year filter unless you tick "Include albums without a year" |
| **Genre** | Genre filter and genre ranking | No genre statistics |
| **Album type** (shown by Plex as "Format"/"Subformat") | Release categories; singles stay out of album rankings | Estimated from the track count (1–2 single, 3–8 EP, 9 or more album) or set by hand in CrateLens |
| **Duration** | Listening time, recognising the same track | No listening time statistics |
| **Cover and artist picture** | All pictures | Empty picture spots |

Not tags, but read from Plex: star ratings, date added, play history, playlists, collections and "Similar artists" / "Similar releases".

**Tip:** put the owner of the release in **Album Artist**, write all taking part artists into the **Artist** tag (for example `Artist A & Artist B`), set the **album type** for singles and EPs, and spell artist names identically everywhere.

## Features in detail

### Home
- Heavy Rotation, top artists, your playlists (with a "more" link to the playlist page) and the rows for your Plex collections "New releases", "Favorite albums" and "Anniversaries" (collections whose name contains "new release", "favorite album" or "anniversar"; for changing entries use a Smart Collection with random sort order in Plex). If one is missing, a guide shows how to create it; in January a pink badge reminds you to update the year filter.
- Rows for the time of day and the season, each with a random mix tile (a click plays 50 tracks, a right-click opens the settings for genres, minimum rating and sizes).
- Global search that continues in the library; "Hide empty sections" hides rows without entries.
- Every album and playlist tile has a play button.

### My Musical Journey
- One tile per calendar year with at least 200 plays (first row from December 1 to January 7, otherwise last). Each review page is stored permanently and only changes through its "Recalculate" button.
- The page starts with the listening heat map, followed by colored key figures and "Now and Then: Top Picks by Period" with the top artists, releases and tracks of each period.
- JPG export in the current theme as a wide page, a poster or one of two square social media pictures ("Social Media 1": top 3 artists, releases and tracks; "Social Media 2": the heat map with your peak time), each with the CrateLens header and a QR code.

### Statistics
- Rankings for artists, tracks, albums, genres and release decades; key figures, timeline and weekday pattern.
- Filters for period, release year or decade (with a button for the current year), genre, user and metric (plays or listening time).
- The same track on several releases is merged; identical timestamps count once.
- Hide artists, albums or tracks from all analyses; create a Plex playlist from the top tracks.
- CSV export for Excel, R or SPSS; offline analysis from a plex_history.json file.

### Library
- Tracks, Albums and Artists views with instant search, filters for genre, year, rating and type, a remembered sort order per view and endless scrolling over very large libraries.
- **Artist pages:** years active, latest and most played releases, all releases grouped by type (albums, EPs, singles, "Appears on" with an optional singles filter, mixtapes, DJ mixes, remix albums, compilations, demos, live albums, soundtracks), list or row view, similar artists and frequent collaborations.
- **Album pages:** tracks with plays and ratings, the featured artists (picture and name, up to eight, more in a pop-up), singles that contain tracks of the album, similar or related releases (similar tracks for singles), play album, scrobble as vinyl, "Refresh release". A right-click on an album name lists similar albums, on an artist name similar artists.
- **Grouped versions:** releases with the same title that differ only by additions such as "Deluxe Edition" or "Re-Issue" become one entry (not for singles); a click asks which version to open. One switch, "Group albums", controls it everywhere.
- **Release types:** taken from your manual choice, then Plex's "Format" field, then estimated from the track count. A small icon shows the source; click it to choose another type or go back to "Automatic". Manual choices can be sent to Plex (Format and Subformat) with the "Album types to Plex" button, with a pause you choose; your music files are never touched.
- Star ratings (half stars) are read from and written to Plex; multi-select adds many tracks to a playlist or many albums to a collection.
- Change artist pictures and album covers with a right-click; missing covers show a clickable placeholder.
- "Update from Plex" scans the library and loads new tracks; "Images & history" refreshes pictures and fetches missed plays of the last 60 days.

### Merging artists, aliases and participants (CrateLens only, nothing changes in Plex)
- The chain symbol next to an artist name links other artists, for example another spelling, to this one. Its page then shows all their releases, tracks, plays and collaborations, and titles such as "A – Title (feat. B)" and "A & B – Title" are counted together.
- **Aliases:** further names of an artist that do not have to exist as an artist in your library. They count as the main artist for the participating artists, for the list of missing participants, for the playlist import and for the search for new releases. No tracks or albums are merged.
- **Participating artists:** a tag such as "A & B" stays one entry unless it is linked to an artist and that artist or one of its aliases is part of the name; then the participants are split (the title stays "A & B – Title").
- **Never split:** for fixed duos such as "A & B" or "A x B", tick "Never split" in the merge window. The exact name is then never split in the participants (a credit with feat. in the title is still split).
- **Participants without an entry:** in the artist view of the library, a list shows artists who appear on more than three releases (threshold adjustable) but have no entry of their own. Select several to search them for new releases at once, or ignore them for good.

### Playlists and collections
- Create, rename, delete and reorder playlists (drag and drop), add or remove tracks, search within a playlist, play a playlist in random order.
- Collections tab with album and artist collections, searchable, with removal of several entries at once.
- Right-click a name to edit description and picture or to delete it. Smart playlists and smart collections: entries are read-only, but name, description and picture can be changed and the rules are shown; the rules themselves are edited in the Plex Web App (buttons lead there).
- Add to existing or new playlists and collections from anywhere with a "+"; recently used targets come first.
- **Import:** m3u, m3u8, pls, xspf, wpl, txt and csv, with a pattern for path lines. Placeholders such as `{artist}`, `{albumartist}`, `{album}`, `{track}` and `{title}` can be used as often as you like (a repeated placeholder must read the same each time); `{*}` ignores a part of the line. Patterns can be saved. Unfound tracks can be saved as a text file.

### Player
- Plays your music in the dashboard, with queue, "up next", seek and volume. It reports "now playing" to Plex and counts each play once, also when Plexamp runs in parallel. The queue is remembered between sessions.
- **Now Playing** (full screen) and **miniplayer**: cover or vinyl record, participating artists with their role, queue with remaining time, search to add tracks ("Queue next" / "Queue last"), reordering by drag and drop.
- A click on a track title plays or queues that track ("Next" / "At end" / "Now"); the clock icon opens its play history; a right-click shows similar tracks.
- Change star ratings in the player bar and in the queue.
- Scrobble a track or a whole album without playing audio (for vinyl).
- **Sleep timer:** stops the music after 30 to 180 minutes or after the queue, shows the time left, optionally finishes the current track and shuts down the computer afterwards.

### New releases
- Button on every artist page, and an overview for your top 50 or top 200 artists or everyone with at least 20 plays in the last two months. Releases are compared with MusicBrainz, Deezer and iTunes by artist and album title; additions such as "Deluxe", "Single" or "EP" are ignored when the track count matches, and for singles the track count is not checked.
- Results are sorted by release date (newest first, switchable); releases from the last 12 months are marked "NEW". A differing track count is flagged and can be hidden. "Open" goes to the first available source (iTunes, then Deezer, then MusicBrainz).
- Entries can be ignored for good. The services are throttled and results are cached; a source that is temporarily unreachable is reported ("N artists incomplete") and can be re-checked on its own.

### History and maintenance tools
- **History:** every individual play with filter and links; plays can be deleted (also from Plex); a button shows only duplicates.
- **Check history:** fetches missed plays (for example from Plexamp) from the last 60 days, also automatically in the background.
- **Transfer plays:** moves the plays of old or renamed tracks (for example "A & B – Title" and "A – Title (feat. B)") to the new track.
- **Assign tracks:** maps the plays of a deleted or retagged track onto its new version without touching Plex; can be undone.
- **Artist duplicates:** finds artists with exactly the same name in the artist tag; ignore a match or merge the entries in Plex (you choose which artist keeps the releases). Merging happens in Plex and can hardly be undone there.

## Rules in detail

### How plays are counted
- Every play comes from the Plex history (any client) plus plays counted by this tool; new plays are fetched incrementally.
- Identical entries with the same timestamp count once; if Plex records the same track on two linked releases within one track length, only one is kept.
- Plex's own play counter is separate from the history entries and does not go down when you delete entries; a difference is normal.

### Who a play counts for
- Release categories and "Most played releases" follow the **album artist** tag (fallback: track artist).
- Artist plays, "Most played tracks", the artist ranking and "Top artists" follow the **track artist** tag (fallback: album artist) as written; "A & B" counts only for "A & B" unless the artists are merged in CrateLens.
- Several artists in one tag are only split to fill "Appears on", "Frequent collaborations" and the participating artists (known artists only).

### Tracks counted as the same
Tracks are merged in rankings and play counts when the artist and title match (case ignored), the durations differ by at most 2 seconds and the release years by at most 1 year. "A & B – Title" and "A – Title (feat. B)" also count as one track. All plays are shown under the version added to your library first. Nothing is written to Plex or your files.

### Scrobble buttons
- The track button counts one play without audio; "Scrobble vinyl" counts every track of an album once.
- The same track is not counted again within 60 seconds; counted plays can be removed in the History window.

### Transfer plays
- Offered for pairs with the same title and the same set of participating artists, written differently (for example "A & B – Title" and "A – Title (feat. B)"). "A – Title (feat. B)" and "B – Title (feat. A)" alone are not treated as duplicates.
- Each play of the older entry is counted once for the newer track (dated now, because Plex cannot backdate) and the oldest history entry of the old track is deleted. This cannot be undone.
- The star rating of the old track is copied if the new one has none (without a rating, the new track gets 5 stars for 5 or more plays, otherwise 4).
- Several cases run in the background one after another. Back up your Plex database before large transfers.

### Assign tracks
- For tracks that no longer exist but have a new version with the same name: accept suggestions one by one or all at once. "Undo" restores the original.

### Hiding in the statistics
- ✕ on an artist hides it only from the artist ranking; on an album, a track or "all plays" it removes those plays from all analyses and exports.
- Library and playlists show everything unless you tick "Apply 'statistics filter'" in the library.

## Good to know
- The interface is a local web page, shown in its own browser window; the program window only starts and stops it. An optional switch warns before closing while music plays or a task is running.
- Pop-ups can be moved by their title bar. Most pop-ups with settings do not close by a click next to them, so entries are not lost by accident.
- An independent hobby project, not affiliated with Plex Inc.; "Plex" and "Plexamp" are trademarks of Plex Inc.
- Changes in Plex (ratings, scrobbles, playlists, collections, history deletions, album types) go through the regular Plex API; back up your Plex database before bulk operations.
