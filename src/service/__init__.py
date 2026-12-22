"""A small API whose security can be read from top to bottom.

config      what it takes from the environment, and what it refuses to start with
passwords   how a password is kept
tokens      the access token
limits      how often somebody may ask
validation  what a body may hold
store       the database
app         the routes, who may call each, and what every answer carries
"""

__version__ = "1.0.0"
