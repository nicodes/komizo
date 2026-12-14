import {render} from "@solidjs/web";
import {createRouter, defineRoute} from "@solidjs/router";
import "./index.css";
import Overview from "./routes/Overview";
import AppDetail from "./routes/AppDetail";

const Router = createRouter({routes: [
  {path: "/", component: Overview},
  defineRoute({path: "/app/:application/:instance", component: AppDetail}),
]});

render(() => <Router/>, document.getElementById("root")!);
