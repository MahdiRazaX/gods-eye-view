import assert from 'node:assert/strict';
import test from 'node:test';
import { placeForStory } from './newsPlace.js';

test('a named city is a city pin, not a guess', () => {
  const place = placeForStory('A hospital in Toronto was locked by ransomware');
  assert.equal(place.level, 'city');
  assert.equal(place.name, 'Toronto');
});

test('a named company is its headquarters', () => {
  const place = placeForStory('Microsoft discloses a breach of its email');
  assert.equal(place.level, 'hq');
  assert.match(place.label, /Microsoft headquarters/);
});

test('a named country is only a country pin', () => {
  const place = placeForStory('Attacks on hospitals rise in Canada');
  assert.equal(place.level, 'country');
  assert.equal(place.name, 'Canada');
});

test('a headquarters beats a country named in the same story', () => {
  const place = placeForStory('Microsoft customers in Canada are affected');
  assert.equal(place.level, 'hq');
});

test('a story that names no place is not pinned', () => {
  assert.equal(placeForStory('A new malware family spreads by email'), null);
});

test('a word inside another word is not a place', () => {
  assert.equal(placeForStory('The intelligence report was brief'), null);
});
