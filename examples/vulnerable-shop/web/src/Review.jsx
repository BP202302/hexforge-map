export function Review({ review }) {
  return <div className="review" dangerouslySetInnerHTML={{ __html: review.body }} />;
}

export const config = {
  apiBase: "https://api.vulnerable-shop.test",
  mapsKey: process.env.REACT_APP_MAPS_KEY,
};
