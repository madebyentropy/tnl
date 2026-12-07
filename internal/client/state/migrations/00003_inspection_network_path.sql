-- +goose Up
ALTER TABLE inspections ADD COLUMN network_path TEXT NOT NULL DEFAULT '';
