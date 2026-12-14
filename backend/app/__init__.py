from app.csv_limits import raise_field_limit as _raise_csv_field_limit

# Huge Tenable "Plugin Output" cells exceed csv's default 131072-character limit.
_raise_csv_field_limit()
