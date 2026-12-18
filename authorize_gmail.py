
import os
import json
import base64

from email.message import EmailMessage

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build


SCOPES = [
    "https://www.googleapis.com/auth/gmail.send"
]


def get_gmail_service():

    token_json = os.environ.get("GMAIL_TOKEN_JSON")

    if token_json:
        token_data = json.loads(token_json)
        creds = Credentials.from_authorized_user_info(
            token_data,
            SCOPES
        )

    else:
        if not os.path.exists("token.json"):
            raise RuntimeError(
                "Gmail is not authorized. Run authorize_gmail.py first."
            )

        creds = Credentials.from_authorized_user_file(
            "token.json",
            SCOPES
        )

    if not creds.valid:

        if creds.expired and creds.refresh_token:
            creds.refresh(Request())

            # Save refreshed credentials only during local development.
            if not token_json:
                with open("token.json", "w") as token:
                    token.write(creds.to_json())

        else:
            raise RuntimeError(
                "Gmail authorization expired. Gmail must be authorized again."
            )

    return build("gmail", "v1", credentials=creds)


def send_single_email(service, recipient, subject, body):

    message = EmailMessage()

    message["To"] = recipient
    message["Subject"] = subject

    message.set_content(body)

    encoded_message = base64.urlsafe_b64encode(
        message.as_bytes()
    ).decode()

    request_body = {
        "raw": encoded_message
    }

    response = (
        service.users()
        .messages()
        .send(
            userId="me",
            body=request_body
        )
        .execute()
    )

    return response.get("id")
