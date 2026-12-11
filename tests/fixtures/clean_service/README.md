# Notes service

A small, correct service used as the benchmark's control: its code looks like
common defects but is not.

## Installation

`pip install -r requirements.txt`

## Configuration

Set `API_TOKEN` and `OPENAI_API_KEY` in the environment.

## Usage

`uvicorn app.main:app`
