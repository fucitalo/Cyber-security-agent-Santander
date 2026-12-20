import sqlite3
con = sqlite3.connect("tutorial.db")


def init_db():
    cur = con.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS movie(title, year, score)")
    con.commit()


def select(name):
    cur = con.cursor()
    res = cur.execute("SELECT name FROM sqlite_master WHERE name = '{name}'")
    return res.fetchone()