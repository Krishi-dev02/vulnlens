import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from signatures import detect_sql_error, SQL_ERRORS

def test_mysql():
    assert detect_sql_error("You have an error in your SQL syntax near ''")[0] == "mysql"
def test_postgres():
    assert detect_sql_error("psycopg2.errors.SyntaxError: syntax error")[0] == "postgresql"
def test_mssql():
    assert detect_sql_error("Unclosed quotation mark after the character string")[0] == "mssql"
def test_oracle():
    assert detect_sql_error("ORA-00933: SQL command not properly ended")[0] == "oracle"
def test_clean_page():
    assert detect_sql_error("<html>Welcome to my shop</html>") is None
    assert SQL_ERRORS.search("all good here") is None
