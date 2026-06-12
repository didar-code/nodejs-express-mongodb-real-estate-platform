# PropertyHub Premium Update

Added in this version:

- Public anonymous browsing on the homepage.
- Public property search/filter/sort.
- Auto image slider on homepage hero.
- Auto mini image slider for each property card.
- Property details page: `/property/:id`.
- Public enquiry form without login.
- Browser localStorage favourites and compare selection.
- Multiple property images upload from admin inventory.
- Admin database settings page: `/admin/database`.
- MongoDB option can be saved in `data/db_config.json`.

## Run

```bash
npm install
npm start
```

Default admin: register username `admin`; it becomes admin automatically.

## MongoDB option

Go to Admin > Property Management > Database.
Save mode as `MongoDB`, MongoDB URI and database name.

Note: this build keeps JSON file storage as the safe default so it runs on normal hosting. The MongoDB connection option is prepared in settings and can be connected to a full database adapter for production.
